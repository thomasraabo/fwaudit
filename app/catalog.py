"""Alle kontroller, så rapporten også kan vise, hvad der er bestået."""

CHECKS = {
    "FW-001": ("Regelsæt", "Ingen any-any regler"),
    "FW-002": ("Regelsæt", "Ingen bred adgang fra internettet"),
    "FW-003": ("Regelsæt", "Ingen regler med service ALL"),
    "FW-004": ("Regelsæt", "Ingen skyggede eller overflødige regler"),
    "FW-011": ("Regelsæt", "Alle regler har navn eller kommentar"),
    "FW-012": ("Regelsæt", "VIP'er eksponerer kun nødvendige porte"),
    "FW-013": ("Regelsæt", "Ingen administrations- eller fildelingsprotokoller publiceret"),
    "FW-006": ("Logging og overvågning", "Alle tilladende regler logger"),
    "FW-007": ("Logging og overvågning", "Deny-regler logger afviste forsøg"),
    "LOG-001": ("Logging og overvågning", "Central logning (FortiAnalyzer/syslog/cloud)"),
    "LOG-002": ("Logging og overvågning", "Syslog sendes krypteret"),
    "LOG-003": ("Logging og overvågning", "Implicit deny logges"),
    "LOG-004": ("Logging og overvågning", "NTP er slået til"),
    "FW-008": ("Sikkerhedsprofiler", "Udgående trafik har sikkerhedsprofiler"),
    "FW-009": ("Sikkerhedsprofiler", "Indgående trafik har IPS"),
    "FW-014": ("Sikkerhedsprofiler", "DoS-politik ved publicerede servere"),
    "ADM-001": ("Administration", "Ingen http/telnet-administration"),
    "ADM-002": ("Administration", "Ingen administration på WAN"),
    "ADM-003": ("Administration", "Trusted hosts på alle administratorer"),
    "ADM-004": ("Administration", "MFA på alle administratorer"),
    "ADM-005": ("Administration", "Ingen standardkonto 'admin'"),
    "ADM-006": ("Administration", "Kort idle timeout"),
    "ADM-007": ("Administration", "strong-crypto slået til"),
    "ADM-008": ("Administration", "Kun TLS 1.2+ til administration"),
    "ADM-009": ("Administration", "Login-banner"),
    "ADM-010": ("Administration", "Lockout ved forkerte logins"),
    "ADM-011": ("Administration", "Maintainer-konto slået fra"),
    "ADM-012": ("Administration", "Private data-kryptering"),
    "ADM-013": ("Administration", "Adgangskodepolitik for administratorer"),
    "ADM-014": ("Administration", "Ingen SNMP v1/v2c"),
    "ADM-015": ("Administration", "SNMPv3 med kryptering"),
    "ADM-016": ("Administration", "USB auto-install slået fra"),
    "VPN-001": ("VPN og fjernadgang", "Stærke IPsec phase 1-algoritmer"),
    "VPN-002": ("VPN og fjernadgang", "IKEv2 og ingen aggressive mode"),
    "VPN-003": ("VPN og fjernadgang", "Dial-up uden delt nøgle"),
    "VPN-004": ("VPN og fjernadgang", "Dead peer detection"),
    "VPN-005": ("VPN og fjernadgang", "Stærk phase 2 med PFS"),
    "VPN-006": ("VPN og fjernadgang", "Ingen SSL VPN"),
    "VPN-007": ("VPN og fjernadgang", "SSL VPN kun TLS 1.2+"),
    "VPN-008": ("VPN og fjernadgang", "MFA på lokale brugere"),
    "SYS-001": ("System og firmware", "Supporteret og opdateret firmware"),
    "SYS-002": ("System og firmware", "Automatisk signaturopdatering"),
    "SYS-003": ("System og firmware", "High availability"),
    "FW-010": ("Objekter og oprydning", "Ingen deaktiverede regler"),
    "OBJ-001": ("Objekter og oprydning", "Ingen ubrugte objekter"),
    "OBJ-002": ("Objekter og oprydning", "Ingen dublerede adresser"),
    "FW-015": ("Objekter og oprydning", "Ingen regler uden hits (kræver hitcounts)"),
    "FW-016": ("Objekter og oprydning", "Ingen forældede regler (kræver hitcounts)"),
}

NEEDS_HITS = {"FW-015", "FW-016"}


def results(findings, have_hits=False):
    """Pr. kontrol: bestået eller fejlet med værste alvor."""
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
