"""The NIS2 Directive (EU 2022/2555), Article 21(2): minimum measures."""

AREAS = {
    "a": "Risk analysis and information system security policies",
    "b": "Incident handling",
    "c": "Business continuity, backup management and crisis management",
    "d": "Supply chain security",
    "e": "Security in acquisition, development and maintenance, including vulnerability handling",
    "f": "Assessing the effectiveness of security measures",
    "g": "Basic cyber hygiene and training",
    "h": "Cryptography and encryption",
    "i": "Human resources security, access control and asset management",
    "j": "Multi-factor authentication and secured communications",
}

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
SEV_WEIGHT = {"critical": 15, "high": 7, "medium": 3, "low": 1, "info": 0}


def coverage(findings):
    """Per NIS2 area: number of findings and worst severity."""
    out = {}
    for k, label in AREAS.items():
        hits = [f for f in findings if k in f.nis2]
        worst = None
        for s in SEVERITIES:
            if any(f.severity == s for f in hits):
                worst = s
                break
        out[k] = {"label": label, "count": len(hits), "worst": worst}
    return out
