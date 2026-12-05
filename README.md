# fwaudit

Firewall-audit på 5 minutter. Upload en FortiGate- eller FortiManager-konfiguration og få en rapport med fund,
prioriteret efter risiko og koblet til NIS2 (artikel 21, stk. 2) og Fortinets best practice. Du får også et
ændringsscript med rollback og en rettet config.

Kører på https://fwaudit.kloevevej46.dk (samme server som madplanen). Se [docs/DEPLOY.md](docs/DEPLOY.md).

## Hvad toolet gør

**Forstår konfigurationen**
- Parser FortiOS CLI (FortiGate backup og FortiManager CLI-eksport), også multi-VDOM og certifikater over flere linjer.
- Opløser adresser, grupper, services, zoner og VIP'er til rigtige IP- og port-mængder, så regler kan sammenlignes.
- Overblik: interfaces og roller, trafik mellem zoner, VPN'er, sikkerhedsprofiler, logning og administratorer.

**Fund (48 kontroller)**
- Regelsæt: any-any, bred adgang fra internettet, service ALL, skyggede og overflødige regler, VIP'er der
  eksponerer alle porte eller RDP/SMB/SSH, regler uden dokumentation.
- Logging: regler uden log, implicit deny, central log (FortiAnalyzer/syslog/cloud), ukrypteret syslog, NTP.
- Sikkerhedsprofiler: udgående trafik uden AV/IPS/webfilter, indgående uden IPS, DoS-politik.
- Administration: http/telnet, administration på WAN, trusted hosts, MFA, standardkontoen admin, timeout,
  strong-crypto, TLS-versioner, lockout, password policy, SNMP, USB auto-install, banner.
- VPN: svage IKE/IPsec-algoritmer og DH-grupper, IKEv1 og aggressive mode, PSK på dial-up, PFS, DPD,
  SSL VPN (Fortinet anbefaler IPsec eller ZTNA), brugere uden MFA.
- System: firmwareversion, signaturopdatering, HA.
- Oprydning: ubrugte objekter, dubletter, deaktiverede regler. Med hitcounts: regler uden hits og forældede regler.

Hvert fund har en forklaring på almindeligt dansk (hvad, betydning, anbefaling), NIS2-område og en rettelse.
Tjeklisten viser også, hvad der er bestået.

**Rettelser**
- Hver rettelse er markeret: *Sikker* (valgt på forhånd), *Kræver vurdering* (kan påvirke drift, fx lukke en tunnel
  eller låse admin ude) eller *Manuel* (kræver input eller redesign, står kun som vejledning).
- Ændringsscript med kommentarer og rollback-script, som sætter værdierne tilbage til den uploadede config.
- Rettet fuld config: de valgte rettelser flettes ind i den originale config. Hemmeligheder bevares.
- Change plan til CAB med risiko, påvirkning og verifikation pr. trin.

**AI-anbefalinger (OpenRouter)**
- AI'en får et anonymiseret overblik over hele regelsættet og arkitekturen og finder forbedringer, regelmotoren
  ikke fanger, laver en prioriteret handlingsplan, en NIS2-vurdering og et ledelsesresumé.
- Anbefalet gratis model: `nvidia/nemotron-3-super-120b-a12b:free`. Reserve: `google/gemma-4-31b-it:free`.
  Skift under Indstillinger.

**Til konsulenten**
- Kunde, enhed, konsulent og change-nr. på rapporten.
- Status pr. fund (Åben, Rettes, Accepteret risiko, Ikke relevant) og en note. Accepterede risici kommer med i
  rapporten med begrundelse, men ikke i ændringerne.
- Sammenligning med en tidligere config: hvad er rettet, og hvad er nyt.
- Eksport: rapport i NetNordic-design (HTML, print til PDF med forside og sidetal), CSV til tickets, JSON til arkiv.
- Collector-script, der henter config og hitcounts direkte fra firewallen (se nedenfor).

## Fortrolighed

- Intet gemmes på disk. En audit ligger i hukommelsen i 60 minutter og slettes derefter. Kun settings.json
  (OpenRouter-nøgle og model) gemmes.
- Hemmeligheder (ENC-værdier, PSK, certifikater) vises aldrig i rapporten.
- Til AI sendes aldrig rå config. Hemmeligheder, kommentarer, beskrivelser, hostnavne, FQDN'er og VPN-modparter
  fjernes. Offentlige IP'er erstattes med dokumentationsadresser. Bruger- og adminnavne erstattes altid.
  *Streng anonymisering* erstatter også navne på objekter, regler og interfaces.
- **Gratis modeller på OpenRouter logger input hos udbyderen.** Brug kun AI på kundedata, når det er aftalt med kunden,
  eller brug en betalt model uden logning.
- Der er ingen login på selve toolet. Rapport-adresser er tilfældige og kan ikke gættes. Indstillinger kræver
  admin-kode. Uploads og AI-kald er begrænset pr. IP.

## Collector: hent direkte fra firewallen

`fwaudit-collect.py` (hentes fra forsiden) køres på konsulentens egen maskine, mens den er på kundens net eller VPN.
Den henter config og hitcounts med et read-only API-token og sender dem til fwaudit. Tokenet forlader aldrig maskinen.
Kun Python 3, intet at installere.

```bash
python3 fwaudit-collect.py --host 10.0.0.1 --customer "Kunde A/S"
```

```bash
python3 fwaudit-collect.py --host 10.0.0.1 --save-only
```

Opret en read-only API-bruger på FortiGate (erstat IP med konsulentens):

```
config system accprofile
    edit "fwaudit_ro"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wanoptgrp read
        set wifi read
    next
end
config system api-user
    edit "fwaudit"
        set accprofile "fwaudit_ro"
        config trusthost
            edit 1
                set ipv4-trusthost 10.0.0.50 255.255.255.255
            next
        end
    next
end
execute api-user generate-key fwaudit
```

Slet API-brugeren igen efter audit'en. Test profilen på jeres første enhed: på nogle versioner kræver
config-backup via API flere rettigheder, og på multi-VDOM kræver `scope=global` global adgang.

## Kør lokalt

```bash
cp .env.example .env
docker compose up -d --build
```

Åbn http://localhost:8081.

Tests:

```bash
docker compose --profile test run --rm --build test
```

## Opbygning

- `app/fortiparse.py`: parser, serializer og fletning af CLI.
- `app/objects.py`: adresser, services og interfaces som mængder.
- `app/checks.py`: alle kontroller. `app/catalog.py`: listen til tjeklisten.
- `app/remediate.py`: ændringsscript, rollback, change plan og rettet config.
- `app/ai.py` og `app/anonymize.py`: OpenRouter og anonymisering.
- `app/hitcounts.py`: hitcounts fra FortiGates REST API.
- `app/collector/fwaudit-collect.py`: collector-scriptet.
- `app/brand.py` og `app/static/netnordic-logo-*.png`: branding.

Versioner følger [Semantic Versioning](https://semver.org). Ændringer står i [CHANGELOG.md](CHANGELOG.md).
