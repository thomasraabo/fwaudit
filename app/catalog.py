"""All checks, so the report can also show what passed."""

CHECKS = {
    "FW-001": ("Rule base", "No any-any policies"),
    "FW-002": ("Rule base", "No broad access from the internet"),
    "FW-003": ("Rule base", "No policies with service ALL"),
    "FW-004": ("Rule base", "No shadowed or redundant policies"),
    "FW-011": ("Rule base", "All policies have a name or comment"),
    "FW-012": ("Rule base", "VIPs expose only required ports"),
    "FW-013": ("Rule base", "No management or file-sharing protocols published"),
    "FW-006": ("Logging and monitoring", "All accept policies log"),
    "FW-007": ("Logging and monitoring", "Deny policies log blocked attempts"),
    "LOG-001": ("Logging and monitoring", "Central logging (FortiAnalyzer/syslog/cloud)"),
    "LOG-002": ("Logging and monitoring", "Syslog is sent encrypted"),
    "LOG-003": ("Logging and monitoring", "Implicit deny is logged"),
    "LOG-004": ("Logging and monitoring", "NTP is enabled"),
    "FW-008": ("Security profiles", "Outbound traffic has security profiles"),
    "FW-009": ("Security profiles", "Inbound traffic has IPS"),
    "FW-014": ("Security profiles", "DoS policy for published servers"),
    "ADM-001": ("Administration", "No http/telnet administration"),
    "ADM-002": ("Administration", "No administration on WAN"),
    "ADM-003": ("Administration", "Trusted hosts on all administrators"),
    "ADM-004": ("Administration", "MFA on all administrators"),
    "ADM-005": ("Administration", "No default 'admin' account"),
    "ADM-006": ("Administration", "Short idle timeout"),
    "ADM-007": ("Administration", "strong-crypto enabled"),
    "ADM-008": ("Administration", "TLS 1.2+ only for administration"),
    "ADM-009": ("Administration", "Login banner"),
    "ADM-010": ("Administration", "Lockout after failed logins"),
    "ADM-011": ("Administration", "Maintainer account disabled"),
    "ADM-012": ("Administration", "Private data encryption"),
    "ADM-013": ("Administration", "Password policy for administrators"),
    "ADM-014": ("Administration", "No SNMP v1/v2c"),
    "ADM-015": ("Administration", "SNMPv3 with encryption"),
    "ADM-016": ("Administration", "USB auto-install disabled"),
    "VPN-001": ("VPN and remote access", "Strong IPsec phase 1 algorithms"),
    "VPN-002": ("VPN and remote access", "IKEv2 and no aggressive mode"),
    "VPN-003": ("VPN and remote access", "Dial-up without pre-shared key"),
    "VPN-004": ("VPN and remote access", "Dead peer detection"),
    "VPN-005": ("VPN and remote access", "Strong phase 2 with PFS"),
    "VPN-006": ("VPN and remote access", "No SSL VPN"),
    "VPN-007": ("VPN and remote access", "SSL VPN TLS 1.2+ only"),
    "VPN-008": ("VPN and remote access", "MFA on local users"),
    "ADV-001": ("VPN and remote access", "ADVPN hub authenticates spokes strongly"),
    "ADV-002": ("VPN and remote access", "ADVPN tunnels use DPD on-idle"),
    "WIFI-001": ("Wi-Fi", "No WEP"),
    "WIFI-002": ("Wi-Fi", "No open (unencrypted) SSIDs"),
    "WIFI-003": ("Wi-Fi", "No WPA (v1) or TKIP"),
    "WIFI-004": ("Wi-Fi", "Staff SSIDs use 802.1X, not a shared password"),
    "WIFI-005": ("Wi-Fi", "Guest SSIDs isolate clients"),
    "WIFI-006": ("Wi-Fi", "Guest Wi-Fi cannot reach internal networks"),
    "WIFI-007": ("Wi-Fi", "Protected Management Frames (802.11w)"),
    "WIFI-008": ("Wi-Fi", "WPA3 in use"),
    "WIFI-009": ("Wi-Fi", "SSID traffic passes the firewall (no unmanaged local bridging)"),
    "WIFI-010": ("Wi-Fi", "FortiAP management only over encrypted protocols"),
    "WIFI-011": ("Wi-Fi", "FortiAP local admin password set"),
    "WIFI-012": ("Wi-Fi", "Rogue AP detection (WIDS) enabled"),
    "WRT-001": ("Wi-Fi", "Live: all FortiAPs online"),
    "WRT-002": ("Wi-Fi", "Live: consistent AP firmware"),
    "WRT-003": ("Wi-Fi", "Live: no foreign APs broadcasting your SSIDs"),
    "WRT-004": ("Wi-Fi", "Live: no unauthorised APs on the wired network"),
    "WRT-005": ("Wi-Fi", "Live: channel utilisation below 70 %"),
    "WRT-006": ("Wi-Fi", "Live: 2.4 GHz on channels 1, 6, 11"),
    "WRT-007": ("Wi-Fi", "Live: clients have good signal"),
    "WRT-008": ("Wi-Fi", "Live: clients mostly on 5/6 GHz"),
    "WRT-009": ("Wi-Fi", "Live: low noise floor"),
    "WRT-010": ("Wi-Fi", "Live: fewer than 40 clients per radio"),
    "WRT-011": ("Wi-Fi", "Live: AP firmware matches the FortiGate release"),
    "WRT-012": ("Wi-Fi", "Live: AP uplinks at 1 Gbit/s or more"),
    "WRT-013": ("Wi-Fi", "Live: multi-gigabit APs on multi-gigabit ports"),
    "SWR-001": ("Switching", "Live: all FortiSwitches online"),
    "SWR-002": ("Switching", "Live: no half-duplex links"),
    "SWR-003": ("Switching", "Live: gigabit ports link at gigabit"),
    "SWR-004": ("Switching", "Live: PoE budget headroom"),
    "SWR-005": ("Switching", "Live: unused ports disabled"),
    "SWR-006": ("Switching", "Live: consistent switch firmware"),
    "SW-001": ("Switching", "FortiSwitch admin password set"),
    "SW-002": ("Switching", "802.1X / NAC on access ports"),
    "SW-003": ("Switching", "Loop protection on access ports"),
    "SW-004": ("Switching", "DHCP snooping on switch VLANs"),
    "SW-005": ("Switching", "Storm control"),
    "SW-006": ("Switching", "Access ports not in the default VLAN"),
    "SDW-001": ("SD-WAN and routing", "SD-WAN has performance SLA health checks"),
    "SDW-002": ("SD-WAN and routing", "Every SD-WAN member is monitored"),
    "SDW-003": ("SD-WAN and routing", "Health checks have SLA targets"),
    "SDW-004": ("SD-WAN and routing", "Health checks probe two or more targets"),
    "SDW-005": ("SD-WAN and routing", "SD-WAN rules steer critical traffic"),
    "SDW-006": ("SD-WAN and routing", "More than one SD-WAN member"),
    "RTG-001": ("SD-WAN and routing", "BGP peers use authentication"),
    "RTG-002": ("SD-WAN and routing", "BGP dynamic neighbors are restricted"),
    "SYS-001": ("System and firmware", "Supported and up-to-date firmware"),
    "SYS-002": ("System and firmware", "Automatic signature updates"),
    "SYS-003": ("System and firmware", "High availability"),
    "FW-010": ("Objects and housekeeping", "No disabled policies"),
    "OBJ-001": ("Objects and housekeeping", "No unused objects"),
    "OBJ-002": ("Objects and housekeeping", "No duplicate addresses"),
    "FW-015": ("Objects and housekeeping", "No policies without hits (requires hit counts)"),
    "FW-016": ("Objects and housekeeping", "No stale policies (requires hit counts)"),
}

NEEDS_HITS = {"FW-015", "FW-016"}

# Checks that only apply when a feature is configured; otherwise they are shown as "not in use"
REQUIRES = {"ADV-001": "advpn", "ADV-002": "advpn", "RTG-001": "bgp", "RTG-002": "bgp",
            **{f"SDW-00{i}": "sdwan" for i in range(1, 7)},
            **{f"WIFI-0{i:02d}": "wifi" for i in range(1, 13)},
            **{f"SW-00{i}": "switch" for i in range(1, 7)},
            **{f"WRT-0{i:02d}": "wifi_live" for i in range(1, 14)},
            **{f"SWR-00{i}": "switch_live" for i in range(1, 7)}}
FEATURE_LABEL = {"advpn": "no ADVPN", "bgp": "no BGP", "sdwan": "no SD-WAN", "wifi": "no managed Wi-Fi",
                 "switch": "no managed FortiSwitch", "wifi_live": "needs live data from the collector",
                 "switch_live": "needs live data from the collector"}


def features(ctxs):
    """Which optional features the configuration uses (decides which checks apply)."""
    from checks import sdwan_block, is_advpn, ssids, managed_switches
    f = set()
    for c in ctxs:
        if sdwan_block(c)[0] is not None:
            f.add("sdwan")
        if any(is_advpn(e) for e in c.cfg_edits("vpn ipsec phase1-interface")):
            f.add("advpn")
        bgp = c.cfg("router bgp")
        if bgp is not None and bgp.get("as") not in (None, "0"):
            f.add("bgp")
        if ssids(c):
            f.add("wifi")
        if managed_switches(c):
            f.add("switch")
    return f


def results(findings, have_hits=False, features=None):
    """Per check: passed, failed with the worst severity, or skipped with the reason."""
    from nis2 import SEVERITIES
    features = set(features or ())
    by = {}
    for f in findings:
        by.setdefault(f.check, []).append(f.severity)
    out = []
    for cid, (cat, title) in CHECKS.items():
        sevs = by.get(cid)
        note = ""
        if sevs:
            worst = min(sevs, key=SEVERITIES.index)
            status = "info" if worst == "info" else "fail"
        elif cid in NEEDS_HITS and not have_hits:
            worst, status, note = None, "skip", "needs hit counts"
        elif cid in REQUIRES and REQUIRES[cid] not in features:
            worst, status, note = None, "skip", FEATURE_LABEL[REQUIRES[cid]]
        else:
            worst, status = None, "pass"
        out.append({"id": cid, "category": cat, "title": title, "status": status, "worst": worst, "note": note})
    return out
