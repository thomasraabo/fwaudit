"""Overview of the configuration: what kind of device it is, and how it is built."""
import ipaddress

from checks import (PROFILE_KEYS, advpn_role, dstaddr, enabled, is_accept, is_guest, managed_switches, policies,
                    sdwan_block, ssids, svc, wan_interfaces)


def _cidr(vals):
    try:
        if len(vals) >= 2:
            return str(ipaddress.IPv4Interface(f"{vals[0]}/{vals[1]}"))
        return vals[0] if vals else ""
    except ValueError:
        return " ".join(vals)


def build(root, header, info, ctxs):
    glob = ctxs[0].glob
    gl = glob.config("system global")
    ha = glob.config("system ha")
    ov = {
        "model": info.get("model"), "version": info.get("version"), "build": info.get("build"),
        "hostname": gl.get("hostname") if gl else None,
        "vdoms": [c.name for c in ctxs] if ctxs[0].multi else [],
        "ha": (ha.get("mode", "standalone") if ha else "standalone"),
        "interfaces": [], "zones": [], "vdom": [],
    }
    ifc = glob.config("system interface")
    wan = set()
    for c in ctxs:
        wan |= wan_interfaces(c)
    for e in ifc.edits() if ifc else []:
        if e.get("status") == "down" and not e.has("ip"):
            continue
        ip = e.getall("ip")
        if not ip and e.get("type") in (None, "physical") and not e.get("role"):
            continue
        ov["interfaces"].append({
            "name": e.name, "vdom": e.get("vdom"), "type": e.get("type", "physical"),
            "role": e.get("role") or ("wan" if e.name in wan else ""), "ip": _cidr(ip),
            "mode": e.get("mode", "static"), "allowaccess": e.getall("allowaccess"), "alias": e.get("alias"),
            "vlanid": e.get("vlanid"), "status": e.get("status", "up"), "wan": e.name in wan,
        })
    for c in ctxs:
        pols = policies(c)
        act = [p for p in pols if enabled(p)]
        acc = [p for p in act if is_accept(p)]
        pairs = {}
        for p in act:
            for s in p.getall("srcintf") or ["?"]:
                for d in p.getall("dstintf") or ["?"]:
                    k = (s, d)
                    pairs[k] = pairs.get(k, 0) + 1
        p1 = c.cfg_edits("vpn ipsec phase1-interface") + c.cfg_edits("vpn ipsec phase1")
        ssl = c.cfg("vpn ssl settings")
        prof = {}
        for path, label in (("antivirus profile", "Antivirus"), ("ips sensor", "IPS"),
                            ("webfilter profile", "Webfilter"), ("application list", "Application control"),
                            ("dnsfilter profile", "DNS filter"), ("firewall ssl-ssh-profile", "SSL inspection")):
            prof[label] = len(c.cfg_edits(path))
        routes = c.cfg_edits("router static")
        ov["vdom"].append({
            "name": c.name,
            "policies": len(pols), "enabled": len(act), "accept": len(acc), "deny": len(act) - len(acc),
            "with_profiles": sum(1 for p in acc if any(p.has(k) for k in PROFILE_KEYS)),
            "log_all": sum(1 for p in act if p.get("logtraffic") == "all"),
            "deep_inspection": sum(1 for p in acc if p.get("ssl-ssh-profile") not in (None, "certificate-inspection",
                                                                                      "no-inspection")),
            "pairs": sorted(((s, d, n) for (s, d), n in pairs.items()), key=lambda x: -x[2])[:20],
            "addresses": len(c.cfg_edits("firewall address")), "addrgrps": len(c.cfg_edits("firewall addrgrp")),
            "services": len(c.cfg_edits("firewall service custom")), "vips": len(c.cfg_edits("firewall vip")),
            "ipsec": [{"name": e.name, "type": e.get("type", "static"), "ike": e.get("ike-version", "1"),
                       "mode": e.get("mode", "main"), "proposal": " ".join(e.getall("proposal")),
                       "dhgrp": " ".join(e.getall("dhgrp")), "auth": e.get("authmethod", "psk"),
                       "interface": e.get("interface")} for e in p1],
            "sslvpn": bool(ssl is not None and ssl.has("source-interface")),
            "profiles": prof, "static_routes": len(routes),
            "sdwan": bool((c.cfg("system sdwan") or c.cfg("system virtual-wan-link")) and
                          (c.cfg("system sdwan") or c.cfg("system virtual-wan-link")).get("status") == "enable"),
            "local_users": len(c.cfg_edits("user local")),
            "local_in": len(c.cfg_edits("firewall local-in-policy")),
            "sdwan_detail": _sdwan(c), "advpn": [{"name": e.name, "role": advpn_role(e)} for e in p1 if advpn_role(e)],
            "bgp": _bgp(c), "wifi": _wifi(c), "switches": _switches(c),
        })
    adm = glob.config("system admin")
    ov["admins"] = len(adm.edits()) if adm else 0
    logs = []
    for path, label in (("log fortianalyzer setting", "FortiAnalyzer"), ("log fortianalyzer-cloud setting",
                                                                         "FortiAnalyzer Cloud"),
                        ("log syslogd setting", "Syslog"), ("log fortiguard setting", "FortiGuard Cloud")):
        for c in ctxs:
            b = c.cfg(path)
            if b is not None and b.get("status") == "enable" and label not in logs:
                logs.append(label)
    ov["logging"] = logs
    ov["inventory"] = inventory(root, ctxs)
    return ov


def _sdwan(c):
    sd, _ = sdwan_block(c)
    if sd is None:
        return None
    sub = lambda n: sd.config(n).edits() if sd.config(n) else []  # noqa: E731
    return {"members": [{"id": m.name, "interface": m.get("interface"), "zone": m.get("zone", "virtual-wan-link"),
                         "gateway": m.get("gateway")} for m in sub("members")],
            "health_checks": [{"name": h.name, "servers": h.getall("server"), "protocol": h.get("protocol", "ping"),
                               "members": h.getall("members") or ["0"], "slas": len(h.config("sla").edits())
                               if h.config("sla") else 0} for h in sub("health-check")],
            "rules": [{"id": r.name, "name": r.get("name", ""), "mode": r.get("mode", "manual")} for r in sub("service")],
            "zones": [z.name for z in sub("zone")]}


def _bgp(c):
    b = c.cfg("router bgp")
    if b is None or b.get("as") in (None, "0"):
        return None
    cnt = lambda n: len(b.config(n).edits()) if b.config(n) else 0  # noqa: E731
    return {"as": b.get("as"), "router_id": b.get("router-id"), "neighbors": cnt("neighbor"),
            "neighbor_groups": cnt("neighbor-group"), "neighbor_ranges": cnt("neighbor-range"),
            "networks": cnt("network")}


def _wifi(c):
    vaps = ssids(c)
    if not vaps:
        return None
    return {"ssids": [{"name": v.name, "ssid": v.get("ssid", v.name), "security": v.get("security", "wpa2-only-personal"),
                       "guest": is_guest(v), "vlan": v.get("vlanid"), "local_bridging": v.get("local-bridging") == "enable",
                       "broadcast": v.get("broadcast-ssid", "enable") == "enable"} for v in vaps],
            "aps": len(c.cfg_edits("wireless-controller wtp")),
            "ap_profiles": [p.name for p in c.cfg_edits("wireless-controller wtp-profile")]}


def _switches(c):
    sws = managed_switches(c)
    if not sws:
        return None
    return [{"name": s.name, "ports": len(s.config("ports").edits()) if s.config("ports") else 0,
             "profile": s.get("switch-profile", "default")} for s in sws]


def inventory(root, ctxs):
    """Every configuration section in the file with its number of entries, so nothing is invisible."""
    seen = {}

    def add(block, scope):
        for b in block.blocks():
            if b.kind != "config" or b.name in ("vdom", "global"):
                continue
            n = len(b.edits())
            key = (b.name, scope)
            seen[key] = seen.get(key, 0) + (n or 0)
    if ctxs and ctxs[0].multi:
        add(ctxs[0].glob, "global")
        for c in ctxs:
            add(c.vdom, c.name)
    else:
        add(root, "")
    # FortiOS writes some families as one section per item (e.g. every "system replacemsg <type> <name>").
    # Group a family when its first two words repeat many times, so the list stays readable.
    fam = {}
    for (name, scope) in seen:
        words = name.split()
        if len(words) > 2:
            fam.setdefault((" ".join(words[:2]), scope), []).append(name)
    out = {}
    for (name, scope), n in seen.items():
        words = name.split()
        key = (" ".join(words[:2]), scope)
        if len(words) > 2 and len(fam.get(key, [])) > 5:
            out[(key[0] + " …", scope)] = out.get((key[0] + " …", scope), 0) + 1
        else:
            out[(name, scope)] = n
    return [{"section": k[0], "scope": k[1], "entries": v} for k, v in sorted(out.items())]


def policy_table(ctx, R=None, limit=400):
    """Compact policy table (used for AI). The order is the evaluation order."""
    rows = []
    for seq, p in enumerate(policies(ctx), 1):
        rows.append({
            "seq": seq, "id": p.name, "name": p.get("name", ""), "status": p.get("status", "enable"),
            "srcintf": p.getall("srcintf"), "dstintf": p.getall("dstintf"),
            "srcaddr": p.getall("srcaddr"), "dstaddr": dstaddr(p) if p.get("internet-service") != "enable"
            else ["ISDB:" + ",".join(p.getall("internet-service-name") or p.getall("internet-service-id"))],
            "service": svc(p) if p.get("internet-service") != "enable" else ["(ISDB)"],
            "action": p.get("action", "deny"), "nat": p.get("nat", "disable"),
            "schedule": p.get("schedule", "always"),
            "users": p.getall("users") + p.getall("groups"),
            "profiles": [k for k in PROFILE_KEYS if p.has(k)] + (
                [f"ssl:{p.get('ssl-ssh-profile')}"] if p.has("ssl-ssh-profile") else []),
            "log": p.get("logtraffic", "utm" if is_accept(p) else "disable"),
        })
        if len(rows) >= limit:
            break
    return rows
