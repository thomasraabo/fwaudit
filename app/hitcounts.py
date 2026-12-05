"""Hitcounts fra FortiGate selv (ikke FortiAnalyzer).

Accepterer JSON fra REST API'et:  GET /api/v2/monitor/firewall/policy?vdom=<vdom>
(eller med ?global=1 for alle VDOMs). Hentes fx med:
  curl -k -H "Authorization: Bearer <token>" "https://<fgt>/api/v2/monitor/firewall/policy?global=1"
"""
import datetime
import json

from checks import Finding, enabled, pol_label, policies, wrap, edit_block


class HitError(ValueError):
    pass


def parse_hits(text):
    """Returnerer {vdom eller None: {policyid: {"hits", "bytes", "last_used"}}}."""
    try:
        data = json.loads(text)
    except ValueError:
        raise HitError("Hitcount-filen er ikke gyldig JSON fra /api/v2/monitor/firewall/policy.")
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
            # v6-trafik tælles separat i ældre versioner
            hits += int(r.get("hit_count6") or 0) if "hit_count6" in r else 0
            d[pid] = {"hits": hits, "bytes": int(r.get("bytes") or 0),
                      "last_used": int(r.get("last_used") or 0) or None}
    if not any(out.values()):
        raise HitError("Fandt ingen regler i hitcount-filen.")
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
                "FW-015", "medium", "Objekter og oprydning", f"{len(zero)} regler er aldrig blevet ramt",
                "FortiGates egne tællere viser 0 hits på reglerne. Bemærk: tællerne nulstilles ved genstart, "
                "så vurdér ud fra enhedens uptime.",
                "Regler, der ikke bruges, er unødig angrebsflade. Ofte er de rester fra gamle projekter.",
                "Deaktivér reglerne i en periode (fx 30 dage). Kommer der ingen klager, så slet dem.",
                ["a", "f", "i"], "Regel-review: ubrugte regler", [pol_label(p) for p in zero],
                "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set status disable"])) for p in zero),
                "optional", ctx, ",".join(p.name for p in zero)))
        if stale:
            out.append(Finding(
                "FW-016", "low", "Objekter og oprydning", f"{len(stale)} regler ikke brugt i over {days} dage",
                f"Reglerne har ikke haft trafik i mere end {days} dage.",
                "Sandsynligvis forældede regler.", "Bekræft med ejeren og deaktivér eller slet.",
                ["a", "i"], "Regel-review: forældede regler",
                [f"{pol_label(p)} (sidst {datetime.date.fromtimestamp(r['last_used']).isoformat()})"
                 for p, r in stale],
                "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set status disable"]))
                          for p, _ in stale), "optional", ctx, ",".join(p.name for p, _ in stale)))
    return out
