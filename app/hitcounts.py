"""Hit counts from the FortiGate itself (not FortiAnalyzer).

Accepts JSON from the REST API:  GET /api/v2/monitor/firewall/policy?vdom=<vdom>
(or with ?global=1 for all VDOMs). Fetch it e.g. with:
  curl -k -H "Authorization: Bearer <token>" "https://<fgt>/api/v2/monitor/firewall/policy?global=1"
"""
import datetime
import json

from checks import Finding, enabled, pol_label, policies, wrap, edit_block


class HitError(ValueError):
    pass


def parse_hits(text):
    """Returns {vdom or None: {policyid: {"hits", "bytes", "last_used"}}}."""
    try:
        data = json.loads(text)
    except ValueError:
        raise HitError("The hit count file is not valid JSON from /api/v2/monitor/firewall/policy.")
    blocks = data if isinstance(data, list) else [data]
    out = {}
    for b in blocks:
        if not isinstance(b, dict):
            continue
        vdom = b.get("vdom")
        res = b.get("results", [])
        if not isinstance(res, list):
            continue
        d = out.setdefault(vdom, {})
        for r in res:
            if not isinstance(r, dict) or "policyid" not in r:
                continue
            pid = str(r["policyid"])
            if pid == "0":
                continue  # implicit deny
            hits = int(r.get("hit_count") or 0)
            # IPv6 traffic is counted separately in older versions
            hits += int(r.get("hit_count6") or 0) if "hit_count6" in r else 0
            d[pid] = {"hits": hits, "bytes": int(r.get("bytes") or 0),
                      "last_used": int(r.get("last_used") or 0) or None}
    if not any(out.values()):
        raise HitError("No policies found in the hit count file.")
    return out


def check_hits(ctxs, hits, days=90, now=None):
    now = now or datetime.datetime.now().timestamp()
    out = []
    for ctx in ctxs:
        h = hits.get(ctx.name) if ctx.name in hits else hits.get(None) or (next(iter(hits.values()))
                                                                           if len(hits) == 1 else {})
        if not h:
            continue
        zero, stale = [], []
        for p in policies(ctx):
            if not enabled(p) or p.name not in h:
                continue
            r = h[p.name]
            if r["hits"] == 0:
                zero.append(p)
            elif r["last_used"] and now - r["last_used"] > days * 86400:
                stale.append((p, r))
        if zero:
            out.append(Finding(
                "FW-015", "medium", "Objects and housekeeping", f"{len(zero)} policies have never been hit",
                "The FortiGate's own counters show 0 hits on the policies. Note: the counters reset at reboot, "
                "so judge this against the device uptime.",
                "Policies that are not used are unnecessary attack surface. Often they are leftovers from old "
                "projects.",
                "Disable the policies for a period (e.g. 30 days). If nobody complains, delete them.",
                ["a", "f", "i"], "Rule review: unused policies", [pol_label(p) for p in zero],
                "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set status disable"])) for p in zero),
                "optional", ctx, ",".join(p.name for p in zero)))
        if stale:
            out.append(Finding(
                "FW-016", "low", "Objects and housekeeping", f"{len(stale)} policies not used for over {days} days",
                f"The policies have had no traffic for more than {days} days.",
                "Probably stale policies.", "Confirm with the owner and disable or delete.",
                ["a", "i"], "Rule review: stale policies",
                [f"{pol_label(p)} (last {datetime.date.fromtimestamp(r['last_used']).isoformat()})"
                 for p, r in stale],
                "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set status disable"]))
                          for p, _ in stale), "optional", ctx, ",".join(p.name for p, _ in stale)))
    return out
