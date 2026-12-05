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


def results(findings, have_hits=False):
    """Per check: passed, or failed with the worst severity."""
    from nis2 import SEVERITIES
    by = {}
    for f in findings:
        by.setdefault(f.check, []).append(f.severity)
    out = []
    for cid, (cat, title) in CHECKS.items():
        sevs = by.get(cid)
        if sevs:
            worst = min(sevs, key=SEVERITIES.index)
            status = "info" if worst == "info" else "fail"
        elif cid in NEEDS_HITS and not have_hits:
            worst, status = None, "skip"
        else:
            worst, status = None, "pass"
        out.append({"id": cid, "category": cat, "title": title, "status": status, "worst": worst})
    return out
