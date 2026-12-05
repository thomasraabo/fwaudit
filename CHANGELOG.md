# Changelog

Alle væsentlige ændringer i projektet. Formatet følger [Keep a Changelog](https://keepachangelog.com/da/1.1.0/),
og versionerne følger [Semantic Versioning](https://semver.org).

## [Ikke udgivet]

## [1.1.0] - 2026-12-05

### Tilføjet
- NetNordic-branding: logo, farver (navy og orange) og Arial i hele toolet.
- Rapporten har en forside i NetNordic-stil, et ledelsesoverblik i tre kolonner og en sidefod med sidetal, når den
  printes til PDF.

## [1.0.0] - 2026-12-05

### Tilføjet
- Upload af FortiGate- og FortiManager-konfiguration (CLI), også multi-VDOM.
- 48 kontroller i regelsæt, administration, logging, sikkerhedsprofiler, VPN, system og oprydning, med forklaring på
  dansk, NIS2-område (artikel 21, stk. 2) og best practice.
- Analyse af skyggede regler ud fra rigtige IP- og port-mængder.
- Score, "Ret først", NIS2-oversigt og best practice-tjekliste (bestået og fejlet).
- Ændringsscript, rollback, rettet fuld config og change plan. Rettelser markeret Sikker, Kræver vurdering eller Manuel.
- Status og note pr. fund, kunde/konsulent/change-nr. på rapporten.
- Sammenligning med en tidligere config.
- Hitcounts fra FortiGates REST API: regler uden hits og forældede regler.
- AI-anbefalinger via OpenRouter med anonymisering (normal og streng) og reservemodel.
- Eksport: HTML-rapport (print til PDF), CSV og JSON.
- Collector-script, der henter config og hitcounts direkte fra firewallen.
- 59 tests.
