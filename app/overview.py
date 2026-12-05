"""Overblik over konfigurationen: hvad er det for en enhed, og hvordan er den bygget op."""
import ipaddress

from checks import PROFILE_KEYS, dstaddr, enabled, is_accept, policies, svc, wan_interfaces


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
                            ("dnsfilter profile", "DNS-filter"), ("firewall ssl-ssl-profile", "SSL-inspektion")):
            prof[label] = len(c.cfg_edits(path))
        routes = c.cfg_edits("router static")
        ov["vdom"].append({
            "name": c.name,
            "policies": len(pols), "enabled": len(act), "accept": len(acc), "deny": len(act) - len(acc),
            "with_profiles": sum(1 for p in acc if any(p.has(k) for k in PROFILE_KEYS)),
            "log_all": sum(1 for p in act if p.get("logtraffic") == "all"),
            "deep_inspection": sum(1 for p in acc if p.get("ssl-ssl-profile") not in (None, "certificate-inspection",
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
    return ov


def policy_table(ctx, R=None, limit=400):
    """Kompakt regeltabel (bruges til AI). Rækkefølgen er evalueringsrækkefølgen."""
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
                [f"ssl:{p.get('ssl-ssl-profile')}"] if p.has("ssl-ssl-profile") else []),
            "log": p.get("logtraffic", "utm" if is_accept(p) else "disable"),
        })
        if len(rows) >= limit:
            break
    return rows
