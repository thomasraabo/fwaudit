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

from checks import Finding, ssids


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
    s = str(v or "").lower()
    if "6g" in s or "6ghz" in s:
        return "6 GHz"
    if "5g" in s or "5ghz" in s or "ac" in s.replace("ax-2g", ""):
        return "5 GHz"
    if "2g" in s or "2.4" in s or s in ("802.11b", "802.11g", "802.11bg"):
        return "2.4 GHz"
    return None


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
                mode = str(_first(r, "mode", "radio_mode", default="")).lower()
                if "monitor" in mode or "disabled" in mode:
                    continue
                ch = _first(r, "oper_chan", "operating_channel", "channel")
                radios.append({
                    "band": _band(_first(r, "radio_type", "band", "phy_mode")) or _band_from_channel(ch),
                    "channel": ch,
                    "util": _num(_first(r, "channel_utilization_percent", "channel_utilization", "chan_util")),
                    "clients": int(_num(_first(r, "client_count", "clients", "sta_count", default=0)) or 0),
                    "noise": _num(_first(r, "noise_floor", "noise")),
                    "interfering": int(_num(_first(r, "interfering_aps", "interfering_ap", default=0)) or 0),
                })
            status = str(_first(a, "status", "state", "connection_state", default="")).lower()
            lst.append({
                "name": str(_first(a, "name", "wtp_id", "serial", default="?")),
                "model": str(_first(a, "model", "wtp_profile", "os_name", default="")),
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
        stats = {"total": 0, "by_band": {}, "by_ssid": {}, "weak": 0, "with_signal": 0, "low_snr": 0}
        for c in clients:
            stats["total"] += 1
            band = _band(_first(c, "band", "radio_type", "phy_mode")) or _band_from_channel(c.get("channel"))
            if band:
                stats["by_band"][band] = stats["by_band"].get(band, 0) + 1
            ssid = str(_first(c, "ssid", "vap_name", default="?"))
            stats["by_ssid"][ssid] = stats["by_ssid"].get(ssid, 0) + 1
            sig = _num(_first(c, "signal", "rssi", "signal_strength"))
            if sig is not None and sig < 0:  # dBm; other scales are ignored rather than guessed
                stats["with_signal"] += 1
                if sig < -75:
                    stats["weak"] += 1
            snr = _num(c.get("snr"))
            if snr is not None and snr < 20:
                stats["low_snr"] += 1
        out["clients"] = stats

    rogues = _results(data.get("wifi_rogue_ap"))
    if rogues is not None:
        lst = []
        for r in rogues:
            status = str(_first(r, "status", "classification", "state", default="unclassified")).lower()
            lst.append({
                "ssid": str(_first(r, "ssid", default="")),
                "bssid": str(_first(r, "bssid", "mac", default="")),
                "status": status,
                "on_wire": bool(_first(r, "is_wired", "on_wire", "onwire", default=False)) and
                str(_first(r, "is_wired", "on_wire", "onwire", default="")).lower() not in ("false", "no", "0"),
                "signal": _num(_first(r, "signal_strength", "signal", "rssi")),
                "channel": _first(r, "channel"),
                "security": str(_first(r, "security_mode", "encryption", "security", default="")),
            })
        out["rogues"] = lst

    sws = _results(data.get("switch_status"))
    if sws is not None:
        out["switches"] = [{
            "name": str(_first(s, "name", "switch-id", "switch_id", "serial", default="?")),
            "online": str(_first(s, "status", "state", "connection_state", default="")).lower()
            in ("connected", "online", "up", "authorized"),
            "status": str(_first(s, "status", "state", default="unknown")),
            "firmware": str(_first(s, "os_version", "version", "firmware", default="")),
        } for s in sws]
    # A FortiGate without FortiAPs/FortiSwitches answers with empty lists: treat that as "no live data"
    if not out["aps"] and not (out["clients"] or {}).get("total") and not out["rogues"]:
        out["aps"] = out["clients"] = out["rogues"] = None
    if not out["switches"]:
        out["switches"] = None
    if all(out[k] is None for k in ("aps", "clients", "rogues", "switches")):
        return None
    return out


def has_wifi(rt):
    return bool(rt) and any(rt.get(k) is not None for k in ("aps", "clients", "rogues"))


def has_switch(rt):
    return bool(rt) and rt.get("switches") is not None


def check(ctxs, rt):
    """Findings from the live data."""
    out = []
    if not rt:
        return out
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
    rogues = rt.get("rogues") or []
    twins = [r for r in rogues if r["ssid"] and r["ssid"] in our_ssids and r["status"] not in ("accepted", "suppressed")]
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
        out.append(Finding(
            "WRT-004", "high", "Wi-Fi", f"{len(wired)} unauthorised access points are connected to your network",
            "The FortiGate sees these unknown access points on the wired network (on-wire rogue).",
            "Someone has plugged a Wi-Fi access point or router into the network, creating a back door that bypasses "
            "your Wi-Fi security and NAC.",
            "Find the switch port (MAC address table) and remove the device. Enable 802.1X/NAC on access ports to "
            "stop this.", ["i"], "Wi-Fi: no unauthorised APs on the network",
            [f"{r['ssid'] or '(hidden)'} {r['bssid']}" for r in wired[:20]], "", "manual", ctx, "wrt-wired"))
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
            f"{round(100 * cl['weak'] / cl['with_signal'])} % of clients have a weak signal",
            f"{cl['weak']} of {cl['with_signal']} connected clients are below -75 dBm.",
            "Clients with a weak signal are slow, drop out and use more airtime, which slows down the whole cell. "
            "It points to coverage gaps or clients that do not roam.",
            "Do a site survey of the weak areas, add or move APs, and enable 802.11k/v/r for better roaming.", ["c"],
            "Wi-Fi: coverage and roaming", [], "", "manual", ctx, "wrt-weak"))
    if cl and cl["total"] >= 10:
        b24 = cl["by_band"].get("2.4 GHz", 0)
        if b24 / cl["total"] > 0.5:
            out.append(Finding(
                "WRT-008", "low", "Wi-Fi", f"{round(100 * b24 / cl['total'])} % of clients use 2.4 GHz",
                f"{b24} of {cl['total']} clients are connected on 2.4 GHz.",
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
    return out
