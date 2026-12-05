"""NIS2-direktivet (EU 2022/2555), artikel 21, stk. 2: minimumsforanstaltninger."""

AREAS = {
    "a": "Risikoanalyse og politikker for informationssikkerhed",
    "b": "Håndtering af hændelser",
    "c": "Driftskontinuitet, backup og krisestyring",
    "d": "Forsyningskædesikkerhed",
    "e": "Sikkerhed ved anskaffelse, udvikling og vedligehold, herunder sårbarhedshåndtering",
    "f": "Vurdering af foranstaltningernes effektivitet",
    "g": "Grundlæggende cyberhygiejne og træning",
    "h": "Kryptografi og kryptering",
    "i": "Personalesikkerhed, adgangsstyring og styring af aktiver",
    "j": "Multifaktorgodkendelse og sikret kommunikation",
}

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_DA = {"critical": "Kritisk", "high": "Høj", "medium": "Middel", "low": "Lav", "info": "Info"}
SEV_WEIGHT = {"critical": 15, "high": 7, "medium": 3, "low": 1, "info": 0}


def coverage(findings):
    """Pr. NIS2-område: antal fund og værste alvor (kun fund med status 'åben')."""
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
