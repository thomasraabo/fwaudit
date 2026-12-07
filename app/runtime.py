"""Live data from the FortiGate (collected by the collector from the monitor API) and checks on it.

The collector sends the raw answers of:
  /api/v2/monitor/wifi/managed_ap                      FortiAPs: status, firmware, radios, channels, load
  /api/v2/monitor/wifi/client                          Wi-Fi clients: SSID, band, signal
  /api/v2/monitor/wifi/rogue_ap                        Access points the FortiAPs can hear (rogue detection)
  /api/v2/monitor/switch-controller/managed-switch/status   FortiSwitch status
Field names differ a little between FortiOS versions, so the parser looks for several names.
Personal data (client MAC addresses, IPs, hostnames, user names) is dropped on parsing and never stored.
"""
import json
import re

from checks import Finding, is_iot, ssids


class RuntimeError_(ValueError):
    pass


def _results(block):
    """The 'results' list of a monitor answer (also when the answer is a list per VDOM)."""
    if block is None:
        return None
    if isinstance(block, list):
        out = []
        for b in block:
            r = _results(b)
            if r:
                out += r
        return out
    if isinstance(block, dict):
        r = block.get("results")
        if isinstance(r, list):
            return [x for x in r if isinstance(x, dict)]
        if isinstance(r, dict):  # some endpoints return a dict keyed by name
            return [dict(v, name=v.get("name", k)) for k, v in r.items() if isinstance(v, dict)]
    return None


def _first(d, *keys, default=None):
    for k in keys:
        v = d.get(k)
        if v not in (None, ""):
            return v
    return default


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _band(v):
    """Band from FortiOS radio types such as '802.11ax-2G', '802.11ac-2G', '802.11be-6G', '802.11a', '11NAHT40PLUS'."""
    s = str(v or "").lower().replace(" ", "")
    # an explicit -2g/-5g/-6g suffix wins (note '802.11ac-2G' is 2.4 GHz)
    for suffix, band in (("6g", "6 GHz"), ("6ghz", "6 GHz"), ("5g", "5 GHz"), ("5ghz", "5 GHz"),
                         ("2g", "2.4 GHz"), ("2.4ghz", "2.4 GHz"), ("2ghz", "2.4 GHz")):
        if s.endswith(suffix) or s.endswith("-" + suffix):
            return band
    if s in ("802.11a", "11a", "802.11ac", "11ac"):
        return "5 GHz"
    if s in ("802.11b", "802.11g", "802.11bg", "11b", "11g", "11bg"):
        return "2.4 GHz"
    return None


def _model(a):
    """FortiAP model. The monitor API has no model field; os_version starts with it ('FP441K-v7.6.5-build1105')."""
    m = _first(a, "model", "platform")
    if m:
        return str(m)
    fw = str(_first(a, "os_version", default=""))
    if "-v" in fw:
        return fw.split("-v")[0]
    return str(_first(a, "serial", default=""))[:6]


def _version(fw):
    """(major, minor, patch) from 'FP441K-v7.6.5-build1105', 'v7.4.3' or '7.2.4'."""
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", str(fw or ""))
    return tuple(int(x) for x in m.groups()) if m else None


def _speed(s):
    """Mbit/s from FortiSwitch speed names: '100full', '1000auto', '2500auto', '10000full', '10Gfull', '25000auto'."""
    s = str(s).lower()
    m = re.match(r"(\d+)(g)?", s)
    if not m:
        return 0
    return int(m.group(1)) * (1000 if m.group(2) else 1)


def _bool(v):
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "yes", "1", "enable", "enabled")


def _band_from_channel(ch):
    c = _num(ch)
    if c is None:
        return None
    return "2.4 GHz" if c <= 14 else "5 GHz"


def parse(text):
    """Returns a compact, anonymous summary of the live data."""
    try:
        data = json.loads(text)
    except ValueError:
        raise RuntimeError_("The live data file is not valid JSON from the fwaudit collector.")
    if not isinstance(data, dict):
        raise RuntimeError_("The live data file has an unexpected format.")
    out = {"collected": data.get("collected"), "aps": None, "clients": None, "rogues": None, "switches": None}

    aps = _results(data.get("wifi_managed_ap"))
    if aps is not None:
        lst = []
        for a in aps:
            radios = []
            for r in a.get("radio") or a.get("radios") or []:
                if not isinstance(r, dict):
                    continue
                # Only radios that serve clients. FortiOS also lists "Monitor", "Virtual Lan AP" and "Not Exist".
                mode = str(_first(r, "mode", "radio_mode", default="ap")).lower()
                if mode not in ("ap", "access point", "access-point"):
                    continue
                ch = _first(r, "oper_chan", "operating_channel", "channel")
                if ch in (None, "", 0):
                    continue
                radios.append({
                    "band": _band(_first(r, "radio_type", "band", "phy_mode")) or _band_from_channel(ch),
                    "channel": ch,
                    "util": _num(_first(r, "channel_utilization_percent", "channel_utilization", "chan_util")),
                    "clients": int(_num(_first(r, "client_count", "clients", "sta_count", default=0)) or 0),
                    "noise": _num(_first(r, "noise_floor", "noise")),
                    "interfering": int(_num(_first(r, "interfering_aps", "interfering_ap", default=0)) or 0),
                })
            status = str(_first(a, "status", "state", "connection_state", default="")).lower()
            # Wired uplink: the fastest port with link, the port's maximum, and the switch port from LLDP
            wired = [w for w in a.get("wired") or [] if isinstance(w, dict)]
            linked = [w for w in wired if _bool(w.get("is_carrier_link")) and (_num(w.get("link_speed_mbps")) or 0) > 0]
            lldp = next((x for x in a.get("lldp") or [] if isinstance(x, dict)), {})
            uplink = None
            if linked:
                best = max(linked, key=lambda w: _num(w.get("link_speed_mbps")) or 0)
                uplink = {"speed": int(_num(best.get("link_speed_mbps")) or 0),
                          "max": int(_num(best.get("max_link_speed")) or 0),
                          "switch": str(lldp.get("system_name") or ""), "port": str(lldp.get("port_id") or "")}
            lst.append({
                "uplink": uplink,
                "mesh": str(a.get("mesh_uplink", "")).lower() == "mesh",
                "name": str(_first(a, "name", "wtp_id", "serial", default="?")),
                "model": _model(a),
                "firmware": str(_first(a, "os_version", "firmware_version", "version", default="")),
                "online": status in ("connected", "online", "up", "run", "running"),
                "status": status or "unknown",
                "clients": int(_num(_first(a, "clients", "client_count", "sta_count",
                                         default=sum(r["clients"] for r in radios))) or 0),
                "radios": radios,
            })
        out["aps"] = lst

    clients = _results(data.get("wifi_client"))
    if clients is not None:
        # Only what the analysis needs. No MAC, IP, host name, user name or manufacturer is kept.
        recs = []
        for c in clients:
            sig = _num(_first(c, "signal", "rssi", "signal_strength"))
            recs.append({
                "vap": str(_first(c, "vap_name", "ssid", default="?")),
                "ssid": str(_first(c, "ssid", "vap_name", default="?")),
                "band": _band(_first(c, "radio_type", "band", "phy_mode")) or _band_from_channel(c.get("channel")),
                "signal": sig if sig is not None and sig < 0 else None,  # dBm only; other scales are ignored
                "snr": _num(c.get("snr")),
            })
        out["clients"] = {"records": recs, "total": len(recs)}

    rogues = _results(data.get("wifi_rogue_ap"))
    if rogues is not None:
        lst = []
        for r in rogues:
            status = str(_first(r, "status", "classification", "state", default="unclassified")).lower()
            lst.append({
                "ssid": str(_first(r, "ssid", default="")),
                "bssid": str(_first(r, "bssid", "mac", default="")),
                "status": status,
                "on_wire": _bool(_first(r, "is_wired", "onwire", "on_wire", default=False)),
                "dead": _bool(_first(r, "is_dead", default=False)),  # not heard any more
                "fake": _bool(_first(r, "is_fake", default=False)),  # FortiOS: fake AP using our SSID/BSSID
                "signal": _num(_first(r, "signal_strength", "signal", "rssi")),
                "channel": _first(r, "channel"),
                "security": str(_first(r, "security_mode", "encryption", "security", default="")),
                "last_seen": str(_first(r, "last_seen", default="")),
            })
        out["rogues"] = lst

    sws = _results(data.get("switch_status"))
    if sws is not None:
        out["switches"] = []
        for s in sws:
            fw = str(_first(s, "os_version", "version", "firmware", default=""))
            ports = []
            for p in s.get("ports") or []:
                if not isinstance(p, dict):
                    continue
                ports.append({
                    "name": str(_first(p, "interface", "port", "name", default="?")),
                    "up": str(p.get("status", "")).lower() == "up",
                    "speed": int(_num(p.get("speed")) or 0),
                    "max": max([_speed(x) for x in p.get("supported_port_speeds") or []] or [0]),
                    "duplex": str(p.get("duplex") or ""),
                    "vlan": str(p.get("vlan") or ""),
                    "poe_w": _num(p.get("port_power")) or 0.0,
                    # links to the FortiGate or to other switches are infrastructure, not user ports
                    "infra": _bool(p.get("fortilink_port")) or bool(p.get("isl_peer_device_name"))
                    or bool(p.get("fgt_peer_device_name")) or _bool(p.get("mclag_icl")),
                })
            out["switches"].append({
                "name": str(_first(s, "name", "switch-id", "switch_id", "serial", default="?")),
                "online": str(_first(s, "status", "state", "connection_state", default="")).lower()
                in ("connected", "online", "up", "authorized"),
                "status": str(_first(s, "status", "state", default="unknown")),
                "firmware": fw,
                "model": fw.split("-v")[0] if "-v" in fw else "",
                "poe_budget": _num(s.get("max_poe_budget")),
                "poe_used": round(sum(p["poe_w"] for p in ports), 1) if ports else None,
                "ports": ports,
            })
    # A FortiGate without FortiAPs/FortiSwitches answers with empty lists: treat that as "no live data"
    if not out["aps"] and not (out["clients"] or {}).get("total") and not out["rogues"]:
        out["aps"] = out["clients"] = out["rogues"] = None
    if not out["switches"]:
        out["switches"] = None
    if all(out[k] is None for k in ("aps", "clients", "rogues", "switches")):
        return None
    return out


IOT_NAME = re.compile(r"iot|sensor|camera|cctv|printer|scanner", re.I)


def summarise(ctxs, rt):
    """Client statistics, split into users, IoT and mesh using the configuration. Drops the per-client records.
    Band and signal figures only count users: IoT devices are often 2.4 GHz only, and mesh 'clients' are APs."""
    if not rt or not rt.get("clients") or "records" not in rt["clients"]:
        return rt
    mesh = {v.name for c in ctxs for v in c.cfg_edits("wireless-controller vap") if v.get("mesh-backhaul") == "enable"}
    iot = {v.name for c in ctxs for v in ssids(c) if is_iot(v)}
    recs = rt["clients"].pop("records")
    users = [r for r in recs if r["vap"] not in mesh and r["vap"] not in iot and not IOT_NAME.search(r["vap"])]
    s = {"total": len(recs), "users": len(users), "mesh": sum(1 for r in recs if r["vap"] in mesh),
         "iot": len(recs) - len(users) - sum(1 for r in recs if r["vap"] in mesh),
         "by_ssid": {}, "by_band": {}, "weak": 0, "with_signal": 0, "low_snr": 0}
    for r in recs:
        if r["vap"] not in mesh:
            s["by_ssid"][r["ssid"]] = s["by_ssid"].get(r["ssid"], 0) + 1
    for r in users:
        if r["band"]:
            s["by_band"][r["band"]] = s["by_band"].get(r["band"], 0) + 1
        if r["signal"] is not None:
            s["with_signal"] += 1
            s["weak"] += r["signal"] < -75
        if r["snr"] is not None and r["snr"] < 20:
            s["low_snr"] += 1
    rt["clients"] = s
    return rt


def has_wifi(rt):
    return bool(rt) and any(rt.get(k) is not None for k in ("aps", "clients", "rogues"))


def has_switch(rt):
    return bool(rt) and rt.get("switches") is not None


def check(ctxs, rt, fortios=None):
    """Findings from the live data. fortios is the FortiGate's version ('7.6.9'), for the AP firmware check."""
    out = []
    if not rt:
        return out
    summarise(ctxs, rt)
    ctx = ctxs[0]
    our_ssids = {v.get("ssid") or v.name for c in ctxs for v in ssids(c)}
    aps = rt.get("aps") or []
    offline = [a for a in aps if not a["online"]]
    if offline:
        out.append(Finding(
            "WRT-001", "high", "Wi-Fi", f"{len(offline)} of {len(aps)} FortiAPs are not connected",
            "Access points that are not online: " + ", ".join(f"{a['name']} ({a['status']})" for a in offline[:20]) + ".",
            "Areas covered by these access points have no or poor Wi-Fi, and the APs receive no configuration or "
            "security updates.",
            "Check power (PoE budget), cabling and the CAPWAP connection to the FortiGate; authorise or remove APs "
            "that are no longer in use.", ["c"], "Wi-Fi: all APs online", [a["name"] for a in offline],
            "", "manual", ctx, "wrt-offline"))
    fw = {}
    for a in aps:
        if a["firmware"]:
            fw.setdefault(a["model"], set()).add(a["firmware"])
    mixed = {m: v for m, v in fw.items() if len(v) > 1}
    if mixed:
        out.append(Finding(
            "WRT-002", "low", "Wi-Fi", "FortiAPs of the same model run different firmware",
            "; ".join(f"{m or 'unknown model'}: {', '.join(sorted(v))}" for m, v in mixed.items()) + ".",
            "Mixed firmware gives inconsistent behaviour, makes troubleshooting harder and often means some APs "
            "lack security fixes.",
            "Upgrade all APs of a model to the same recommended FortiAP firmware (check the FortiOS compatibility "
            "matrix).", ["e"], "Wi-Fi: consistent, current AP firmware", sorted(mixed), "", "manual", ctx, "wrt-fw"))
    # AP firmware behind the FortiGate's release (FortiAP releases follow FortiOS: 7.6 with 7.6, and so on)
    fgt = _version(fortios)
    if fgt:
        behind = [a for a in aps if _version(a["firmware"]) and _version(a["firmware"])[:2] < fgt[:2]]
        if behind:
            far = any(fgt[1] - _version(a["firmware"])[1] >= 4 or _version(a["firmware"])[0] < fgt[0] for a in behind)
            out.append(Finding(
                "WRT-011", "medium" if far else "low", "Wi-Fi",
                f"{len(behind)} FortiAPs run older firmware than the FortiGate ({fgt[0]}.{fgt[1]})",
                ", ".join(f"{a['name']} ({a['model']} {'.'.join(map(str, _version(a['firmware'])))})"
                          for a in behind[:15]) + f" on a FortiGate with FortiOS {fortios}.",
                "Older AP firmware misses security fixes and newer features (e.g. WPA3 and 802.11be improvements), "
                "and very old branches may soon or already be out of support for the AP model.",
                "Upgrade the APs to the firmware branch that matches FortiOS (see the FortiAP/FortiOS compatibility "
                "matrix), or to the latest supported release for models that cannot run it.", ["e"],
                "Wi-Fi: AP firmware matches FortiOS", [a["name"] for a in behind], "", "manual", ctx, "wrt-fwold"))
    rogues = rt.get("rogues") or []
    # Evil twin: an active AP with one of our SSIDs that is not ours, or one FortiOS itself flags as fake
    twins = [r for r in rogues if r["status"] not in ("accepted", "suppressed") and
             (r.get("fake") or (r["ssid"] and r["ssid"] in our_ssids and not r.get("dead")))]
    if twins:
        out.append(Finding(
            "WRT-003", "high", "Wi-Fi", f"{len(twins)} foreign access points broadcast your SSIDs (possible evil twin)",
            "Access points that are not yours were heard broadcasting: " +
            ", ".join(sorted({r['ssid'] for r in twins})) + ".",
            "A fake access point with your network name can trick devices into connecting and capture passwords "
            "or traffic. It can also be a neighbour's or an old AP, which should be cleaned up.",
            "Locate the devices (signal strength and the APs that hear them), classify them, and consider WIDS "
            "suppression where legally allowed. Use 802.1X with server certificate validation so clients reject "
            "fake networks.", ["b", "i"], "Wi-Fi: rogue AP handling",
            [f"{r['ssid']} {r['bssid']} (ch {r['channel']})" for r in twins[:20]], "", "manual", ctx, "wrt-twin"))
    wired = [r for r in rogues if r["on_wire"] and r["status"] not in ("accepted", "suppressed")]
    if wired:
        active = [r for r in wired if not r.get("dead")]
        open_ = [r for r in wired if r["security"].strip().lower() in ("open", "none", "")]

        def desc(r):
            return (f"{r['ssid'] or '(hidden)'} {r['bssid']} · {r['security'] or 'unknown security'}"
                    + (f" · {r['signal']:.0f} dBm" if r["signal"] is not None else "")
                    + (f" · last seen {r['last_seen']}" if r.get("dead") and r.get("last_seen") else ""))
        out.append(Finding(
            "WRT-004", "high" if active else "medium", "Wi-Fi",
            f"{len(wired)} unauthorised access points seen on your wired network" +
            ("" if active else " (not active right now)"),
            "The FortiGate has seen these unknown access points on the wired network (on-wire rogue)" +
            (f"; {len(open_)} of them without encryption" if open_ else "") + ": " +
            "; ".join(desc(r) for r in wired[:10]) + ".",
            "A device with its own Wi-Fi is plugged into the network (often a printer, IoT gadget in setup mode, a "
            "travel router or a phone hotspot bridged to a PC). It is a back door that bypasses your Wi-Fi "
            "security and NAC, especially when it is open.",
            "Find the device (strong signal means close to an AP; the switch MAC table shows the port), switch off "
            "its Wi-Fi or remove it, and classify it as accepted if it is legitimate. Enable 802.1X/NAC on access "
            "ports to stop this.", ["i"], "Wi-Fi: no unauthorised APs on the network",
            [desc(r) for r in wired[:20]], "", "manual", ctx, "wrt-wired"))
    busy = [(a, r) for a in aps for r in a["radios"] if r["util"] is not None and r["util"] >= 70]
    if busy:
        out.append(Finding(
            "WRT-005", "medium", "Wi-Fi", f"{len(busy)} radios have high channel utilisation (70 % or more)",
            ", ".join(f"{a['name']} {r['band'] or ''} ch {r['channel']}: {r['util']:.0f} %" for a, r in busy[:15]) + ".",
            "A busy channel means slow Wi-Fi, dropped calls and retries for everyone on that AP.",
            "Move clients to 5 GHz (band steering), reduce 2.4 GHz radios, use narrower 5 GHz channels in dense "
            "areas, and check for interference from neighbouring networks.", ["c"], "Wi-Fi: channel capacity",
            [f"{a['name']} ch {r['channel']}" for a, r in busy], "", "manual", ctx, "wrt-busy"))
    # Non-overlapping 2.4 GHz plans: 1/6/11 (worldwide) and 1/5/9/13 (Europe, 20 MHz). Mixing them overlaps too.
    ch24 = [(a, r, int(_num(r["channel"]))) for a in aps for r in a["radios"]
            if r["band"] == "2.4 GHz" and _num(r["channel"]) is not None]
    used = {c for _, _, c in ch24}
    plan = {1, 6, 11} if used <= {1, 6, 11} else {1, 5, 9, 13} if used <= {1, 5, 9, 13} else {1, 6, 11}
    bad24 = [(a, r) for a, r, c in ch24 if c not in plan]
    if bad24:
        out.append(Finding(
            "WRT-006", "low", "Wi-Fi", f"{len(bad24)} 2.4 GHz radios use overlapping channels",
            ", ".join(f"{a['name']} ch {r['channel']}" for a, r in bad24[:15]) + ".",
            "In 2.4 GHz only channels 1, 6 and 11 (or 1, 5, 9 and 13 in Europe) do not overlap. Other channels, or a "
            "mix of the two plans, interfere with their neighbours.",
            "Use one channel plan for all APs: 1, 6, 11 or (in Europe, 20 MHz) 1, 5, 9, 13. Set it in the AP "
            "profiles and let DARRP choose among those channels.",
            ["c"], "Wi-Fi: 2.4 GHz channel plan", [f"{a['name']} ch {r['channel']}" for a, r in bad24], "",
            "manual", ctx, "wrt-ch24"))
    noisy = [(a, r) for a in aps for r in a["radios"] if r["noise"] is not None and r["noise"] > -85]
    if noisy:
        out.append(Finding(
            "WRT-009", "low", "Wi-Fi", f"{len(noisy)} radios report a high noise floor",
            ", ".join(f"{a['name']} ch {r['channel']}: {r['noise']:.0f} dBm" for a, r in noisy[:15]) + ".",
            "A noise floor above about -85 dBm points to non-Wi-Fi interference (e.g. microwave ovens, wireless "
            "cameras, Bluetooth), which lowers speed and range.",
            "Find the source with a spectrum analysis (FortiAP spectrum analyser) and change channel or remove it.",
            ["c"], "Wi-Fi: interference", [f"{a['name']} ch {r['channel']}" for a, r in noisy], "", "manual", ctx,
            "wrt-noise"))
    crowded = [(a, r) for a in aps for r in a["radios"] if r["clients"] >= 40]
    if crowded:
        out.append(Finding(
            "WRT-010", "medium", "Wi-Fi", f"{len(crowded)} radios serve 40 or more clients",
            ", ".join(f"{a['name']} {r['band'] or ''}: {r['clients']} clients" for a, r in crowded[:15]) + ".",
            "Too many clients on one radio give poor performance for everybody, especially for voice and video.",
            "Add access points in these areas or balance clients with band steering and load balancing in the "
            "AP profiles.", ["c"], "Wi-Fi: capacity per AP", [a["name"] for a, _ in crowded], "", "manual", ctx,
            "wrt-crowded"))
    cl = rt.get("clients")
    if cl and cl["with_signal"] >= 10 and cl["weak"] / cl["with_signal"] >= 0.2:
        out.append(Finding(
            "WRT-007", "medium", "Wi-Fi",
            f"{round(100 * cl['weak'] / cl['with_signal'])} % of user devices have a weak signal",
            f"{cl['weak']} of {cl['with_signal']} connected user devices are below -75 dBm "
            "(IoT devices and mesh links are not counted).",
            "Clients with a weak signal are slow, drop out and use more airtime, which slows down the whole cell. "
            "It points to coverage gaps or clients that do not roam.",
            "Do a site survey of the weak areas, add or move APs, and enable 802.11k/v/r for better roaming.", ["c"],
            "Wi-Fi: coverage and roaming", [], "", "manual", ctx, "wrt-weak"))
    users_banded = sum(cl["by_band"].values()) if cl else 0
    if cl and users_banded >= 10:
        b24 = cl["by_band"].get("2.4 GHz", 0)
        if b24 / users_banded > 0.5:
            out.append(Finding(
                "WRT-008", "low", "Wi-Fi", f"{round(100 * b24 / users_banded)} % of user devices use 2.4 GHz",
                f"{b24} of {users_banded} user devices are connected on 2.4 GHz (IoT devices and mesh links are "
                "not counted).",
                "2.4 GHz is slower and more crowded. Modern devices should normally be on 5 or 6 GHz.",
                "Enable band steering (frequency handoff) and consider limiting which SSIDs are offered on 2.4 GHz.",
                ["c"], "Wi-Fi: band steering", [], "", "manual", ctx, "wrt-24"))
    sws = rt.get("switches") or []
    sw_off = [s for s in sws if not s["online"]]
    if sw_off:
        out.append(Finding(
            "SWR-001", "high", "Switching", f"{len(sw_off)} of {len(sws)} FortiSwitches are not connected",
            "Switches that are not online: " + ", ".join(f"{s['name']} ({s['status']})" for s in sw_off[:20]) + ".",
            "Devices behind these switches may be offline, and the switches are not managed or updated.",
            "Check the FortiLink connection, power and uplinks; remove switches that are decommissioned.", ["c"],
            "Switching: all switches online", [s["name"] for s in sw_off], "", "manual", ctx, "swr-offline"))
    out += _check_uplinks(aps, ctx)
    out += _check_switch_ports(ctxs, sws, aps, ctx)
    return out


def _where(a):
    u = a["uplink"]
    return f"{u['switch']} {u['port']}".strip() if u and (u["switch"] or u["port"]) else "unknown switch port"


def _check_uplinks(aps, ctx):
    """FortiAP wired links (from the APs themselves, with the switch port from LLDP)."""
    out = []
    wired = [a for a in aps if a["online"] and a.get("uplink") and not a.get("mesh")]
    slow = [a for a in wired if a["uplink"]["speed"] < 1000]
    if slow:
        out.append(Finding(
            "WRT-012", "medium", "Wi-Fi", f"{len(slow)} FortiAPs are connected at less than 1 Gbit/s",
            ", ".join(f"{a['name']} ({a['model']}) at {a['uplink']['speed']} Mbit/s on {_where(a)}"
                      + (f", the AP supports {a['uplink']['max']} Mbit/s" if a['uplink']['max'] else "")
                      for a in slow[:10]) + ".",
            "All Wi-Fi traffic through the AP has to pass this link, so every client on it is capped at that speed. "
            "100 Mbit/s on a gigabit port almost always means a damaged cable, a bad connector or a cable with only "
            "two pairs.",
            "Re-terminate or replace the cable (Cat 6 for multi-gigabit), and check the patch panel and the switch "
            "port. The port should negotiate 1 Gbit/s or more.", ["c"], "Wi-Fi: AP uplinks at full speed",
            [f"{a['name']} → {_where(a)}" for a in slow], "", "manual", ctx, "wrt-slowlink"))
    # Multi-gigabit APs on 1 Gbit/s ports (2.5 Gbit/s or more is fine for today's APs)
    capped = [a for a in wired if a["uplink"]["speed"] == 1000 and a["uplink"]["max"] > 1000]
    if capped:
        out.append(Finding(
            "WRT-013", "low", "Wi-Fi", f"{len(capped)} multi-gigabit FortiAPs run on 1 Gbit/s switch ports",
            ", ".join(f"{a['name']} ({a['model']}) at {a['uplink']['speed']} of {a['uplink']['max']} Mbit/s on "
                      f"{_where(a)}" for a in capped[:10]) + ".",
            "Wi-Fi 6E/7 access points can move more than 1 Gbit/s. On a 1 Gbit/s port the wired link becomes the "
            "bottleneck when many clients are busy.",
            "When convenient, move these APs to multi-gigabit (2.5/5 Gbit/s) PoE ports, or plan such a switch for "
            "the area.", ["c"], "Wi-Fi: uplink capacity", [f"{a['name']} → {_where(a)}" for a in capped], "",
            "manual", ctx, "wrt-capped"))
    return out


def _check_switch_ports(ctxs, sws, aps, ctx):
    """FortiSwitch ports from the live status, combined with the switch configuration."""
    out = []
    sws = [s for s in sws if s["online"] and s["ports"]]
    if not sws:
        return out
    ap_ports = {(a["uplink"]["switch"], a["uplink"]["port"]) for a in aps if a.get("uplink")}
    user = [(s, p) for s in sws for p in s["ports"] if not p["infra"]]
    half = [(s, p) for s, p in user if p["up"] and p["duplex"].lower() == "half"]
    if half:
        out.append(Finding(
            "SWR-002", "medium", "Switching", f"{len(half)} switch ports run at half duplex",
            ", ".join(f"{s['name']} {p['name']} ({p['speed']} Mbit/s half, VLAN {p['vlan']})" for s, p in half[:10]) + ".",
            "Half duplex today almost always means a duplex mismatch, a broken cable or a very old device. It gives "
            "collisions, retransmissions and an unstable connection.",
            "Check the cable and the device's network settings; set both ends to auto-negotiation.", ["c"],
            "Switching: full duplex links", [f"{s['name']} {p['name']}" for s, p in half], "", "manual", ctx,
            "swr-half"))
    slow = [(s, p) for s, p in user if p["up"] and 0 < p["speed"] < 1000 <= p["max"]
            and (s["name"], p["name"]) not in ap_ports and p["duplex"].lower() != "half"]
    if slow:
        out.append(Finding(
            "SWR-003", "low", "Switching", f"{len(slow)} gigabit switch ports have linked at 10/100 Mbit/s",
            ", ".join(f"{s['name']} {p['name']} at {p['speed']} Mbit/s (VLAN {p['vlan']})" for s, p in slow[:12]) + ".",
            "Either the device only supports 10/100 Mbit/s (common for printers, IoT and older equipment) or the "
            "cable is faulty. For PCs, servers and uplinks it is usually a cable problem.",
            "Check which devices these are. Replace the cable where the device supports gigabit.", ["c"],
            "Switching: links at expected speed", [f"{s['name']} {p['name']}" for s, p in slow], "", "manual", ctx,
            "swr-slow"))
    hot = [s for s in sws if s["poe_budget"] and s["poe_used"] is not None and s["poe_used"] >= 0.8 * s["poe_budget"]]
    if hot:
        out.append(Finding(
            "SWR-004", "medium", "Switching", f"{len(hot)} switches use 80 % or more of their PoE budget",
            ", ".join(f"{s['name']}: {s['poe_used']:.0f} of {s['poe_budget']:.0f} W" for s in hot) + ".",
            "When the budget runs out, the switch powers down ports by priority. Access points and cameras can then "
            "go offline when one more device is plugged in, or after a firmware upgrade raises their draw.",
            "Spread PoE devices over more switches, set PoE port priorities for critical devices, or add a switch "
            "with a larger budget.", ["c"], "Switching: PoE headroom", [s["name"] for s in hot], "", "manual", ctx,
            "swr-poe"))
    # unused ports that are still enabled in the configuration
    cfg_ports = {}
    for c in ctxs:
        for sw in c.cfg_edits("switch-controller managed-switch"):
            pb = sw.config("ports")
            for p in pb.edits() if pb else []:
                cfg_ports[(sw.name, p.name)] = p.get("status", "up")
    unused = [(s, p) for s, p in user if not p["up"] and cfg_ports.get((s["name"], p["name"]), "up") != "down"
              and (s["name"], p["name"]) not in ap_ports]
    if len(unused) >= 4:
        per = {}
        for s, p in unused:
            per.setdefault(s["name"], []).append(p["name"])
        out.append(Finding(
            "SWR-005", "low", "Switching", f"{len(unused)} unused switch ports are enabled",
            "Ports without link that are still enabled: " + "; ".join(f"{n}: {len(v)} ports" for n, v in per.items()) + ".",
            "Anyone with physical access can plug a device into a live port and get network access in its VLAN. "
            "Shutting unused ports (or parking them in an isolated VLAN) closes that door.",
            "Disable unused ports, or assign them to an isolated 'parking' VLAN without routing. Enable them when "
            "needed (or use NAC so unknown devices are isolated automatically).", ["i"],
            "Switching: unused ports disabled", [f"{s['name']} {p['name']}" for s, p in unused],
            "\n".join(f"config switch-controller managed-switch\n    edit {_q(n)}\n        config ports\n" +
                      "\n".join(f"            edit {_q(pn)}\n                set status down\n            next" for pn in v)
                      + "\n        end\n    next\nend" for n, v in per.items()),
            "optional", ctx, "swr-unused"))
    fw = {}
    for s in sws:
        if s["model"] and s["firmware"]:
            fw.setdefault(s["model"], set()).add(s["firmware"].split(",")[0])
    mixed = {m: v for m, v in fw.items() if len(v) > 1}
    if mixed:
        out.append(Finding(
            "SWR-006", "low", "Switching", "FortiSwitches of the same model run different firmware",
            "; ".join(f"{m}: {', '.join(sorted(v))}" for m, v in mixed.items()) + ".",
            "Mixed firmware gives inconsistent behaviour and usually means some switches lack fixes.",
            "Upgrade all switches of a model to the same recommended release (check the FortiSwitch/FortiOS "
            "compatibility matrix).", ["e"], "Switching: consistent firmware", sorted(mixed), "", "manual", ctx,
            "swr-fw"))
    return out


def _q(v):
    from fortiparse import quote
    return quote(v)
