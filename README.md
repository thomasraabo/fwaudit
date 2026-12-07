# fwaudit

Firewall audit in 5 minutes. Upload a FortiGate or FortiManager configuration and get a report with findings,
prioritised by risk and mapped to NIS2 (Article 21(2)) and Fortinet best practice. You also get a change
script with rollback and a corrected config.

Runs at https://fwaudit.kloevevej46.dk. See [docs/DEPLOY.md](docs/DEPLOY.md).

## What the tool does

**Understands the configuration**
- Parses FortiOS CLI (FortiGate backup and FortiManager CLI export), including multi-VDOM and multi-line certificates.
- Resolves addresses, groups, services, zones and VIPs into real IP and port sets, so policies can be compared.
- Overview: interfaces and roles, traffic between zones, VPNs, security profiles, logging and administrators.

**Findings (95 checks)**
- Rule base: any-any, broad access from the internet, service ALL, shadowed and redundant policies, VIPs that
  expose all ports or RDP/SMB/SSH, undocumented policies.
- Logging: policies without logging, implicit deny, central logging (FortiAnalyzer/syslog/cloud), unencrypted syslog, NTP.
- Security profiles: outbound traffic without AV/IPS/web filter, inbound without IPS, DoS policy.
- Administration: http/telnet, administration on WAN, trusted hosts, MFA, the default admin account, timeout,
  strong-crypto, TLS versions, lockout, password policy, SNMP, USB auto-install, banner.
- VPN: weak IKE/IPsec algorithms and DH groups, IKEv1 and aggressive mode, PSK on dial-up, PFS, DPD,
  SSL VPN (Fortinet recommends IPsec or ZTNA), users without MFA.
- Wi-Fi (FortiAP): WEP, open SSIDs, WPA/TKIP, PSK on staff networks, guest isolation, guest Wi-Fi reaching internal
  networks, PMF, WPA3, local bridging, AP management protocols and password, rogue AP detection (WIDS).
- FortiSwitch: admin password, 802.1X/NAC, loop protection, DHCP snooping, storm control, default VLAN.
- SD-WAN, ADVPN and routing: health checks/SLA, unmonitored members, probe targets, rules, single link, ADVPN hub
  authentication and DPD, BGP authentication and open neighbor ranges.
- Live data (from the collector): offline APs/switches, AP firmware (also against the FortiGate's release),
  evil-twin SSIDs, rogue APs on the wire, channel load, 2.4 GHz channel plan, noise, clients per radio, weak signal,
  band usage (users counted apart from IoT and mesh), AP uplink speed and switch port (via LLDP), half-duplex and
  slow switch ports, PoE budget, unused but enabled switch ports, switch firmware.
- System: firmware version, signature updates, HA.
- Housekeeping: unused objects, duplicates, disabled policies. With hit counts: policies without hits and stale policies.

Each finding has a plain-language explanation (what, why it matters, recommendation), a NIS2 area and a fix.
The checklist also shows what passed.

**Fixes**
- Each fix is marked *Safe* (pre-selected), *Needs review* (may affect operations, e.g. drop a tunnel or lock
  out an admin) or *Manual* (needs input or a redesign, shown as guidance only).
- Change script with comments, and a rollback script that sets the values back to the uploaded config.
- Corrected full config: the selected fixes are merged into the original config. Secrets are kept.
- Change plan for the CAB with risk, impact and verification per step.

**AI recommendations (OpenRouter)**
- The AI receives an anonymised overview of the whole rule base and architecture, finds improvements the rule
  engine does not catch, and writes a short management summary, a **Top 5 actions** list (why, how, effort),
  a NIS2 assessment and quick wins. Every answer is cleaned and shortened before it is shown, so the report
  stays readable even when a free model rambles.
- Recommended free model: `nvidia/nemotron-3-ultra-550b-a55b:free`. Fallback: `openrouter/free` (OpenRouter's
  router, which picks whichever free model is available). Choose from a dropdown of all free models under Settings,
  or enter any OpenRouter model id (e.g. a paid model).
- If the chosen models are busy or gone, the analysis automatically tries up to 6 other free models. When the daily
  free limit on the key is used up (about 50 requests/day without credits), it says so straight away.

**For the consultant**
- Customer, device, consultant and change number on the report.
- Status per finding (Open, To be fixed, Accepted risk, Not applicable) and a note. Accepted risks are included in
  the report with the justification, but not in the changes.
- Comparison with a previous config: what has been fixed and what is new.
- Every output button shows the result on a page in the tool, with a *Download file* button:
  report in NetNordic design (HTML and PDF with cover page and page numbers), change script, rollback,
  corrected config, change plan, CSV for tickets and JSON for the archive.
- Collectors for Windows, macOS and Python that fetch config and hit counts directly from the firewall (see below).

## Confidentiality

- Nothing is stored on disk. An audit is kept in memory for 60 minutes and then deleted. Only settings.json
  (OpenRouter key and model) is stored.
- Secrets (ENC values, PSKs, certificates) are never shown in the report.
- Raw config is never sent to the AI. Secrets, comments, descriptions, hostnames, FQDNs and VPN peers are removed.
  Public IPs are replaced with documentation addresses. User and admin names are always replaced.
  *Strict anonymisation* also replaces the names of objects, policies and interfaces.
- **Free models on OpenRouter log input at the provider.** Only use AI on customer data when this has been agreed
  with the customer, or use a paid model without logging.
- There is no login on the tool itself. Report addresses are random and cannot be guessed. Settings require the
  admin password. Uploads and AI calls are rate limited per IP.

## Collector: fetch directly from the firewall

The collector runs on the consultant's own laptop while on the customer's network or VPN. It fetches the config and
hit counts and sends them to fwaudit. **Nothing to install** on Windows or macOS. Download it from the front page.

Log in with either:
- **An admin username and password**, the same as the web GUI (a read-only admin is enough). The collector logs out
  again when it is done. Admins with two-factor authentication cannot be used this way; use a token instead.
- **An API token** from a REST API admin (see below).

The login or token is only sent to the FortiGate, never to fwaudit.

Besides the config and hit counts, the collector fetches live status from the monitor API: FortiAPs, Wi-Fi clients,
rogue APs and FortiSwitches. fwaudit keeps only aggregated figures; client MAC/IP addresses, host names and user names
are dropped as soon as the data arrives. The API user needs read access to Wi-Fi and switch status (`wifi read`,
`netgrp read`); without it the collector simply continues without live data.

The REST API uses the same port as the web GUI. If the GUI runs on another port than 443 (e.g. 8443), the
collector finds it by itself; you can also give it as `192.168.1.1:8443`. The interface you connect to must
allow `https` (`set allowaccess ... https`).

| OS | File | How to run |
|----|------|------------|
| Windows | `fwaudit-collect.cmd` | Double-click and answer the questions. If SmartScreen warns: *More info* → *Run anyway*. Uses the PowerShell built into Windows (5.1 or 7) and is not blocked by the execution policy. |
| Windows | `fwaudit-collect.ps1` | The same script on its own: `powershell -ExecutionPolicy Bypass -File .\fwaudit-collect.ps1`. Windows blocks `.\fwaudit-collect.ps1` by default. |
| macOS | `fwaudit-collect.command` | In Terminal: `bash ~/Downloads/fwaudit-collect.command`. Uses bash and curl from macOS. Also works on Linux. |
| Any | `fwaudit-collect.py` | `python3 fwaudit-collect.py --host 10.0.0.1 --customer "Customer Ltd"`. Python 3.8+ standard library only. |

Non-interactive use:

```powershell
powershell -ExecutionPolicy Bypass -File .\fwaudit-collect.ps1 -FgtHost 10.0.0.1 -Customer "Customer Ltd" -Insecure
```

```bash
bash fwaudit-collect.command --host 10.0.0.1 --customer "Customer Ltd" --insecure
```

`-SaveOnly` / `--save-only` saves the files in Downloads instead of uploading them. `-User admin` / `--user admin`
logs in with an admin account. For scripted use the token or password can come from the environment variables
`FGT_TOKEN` and `FGT_PASSWORD`.

To use a token instead of a login, create a read-only API user on the FortiGate (replace the IP with the consultant's):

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

Delete the API user again after the audit. Test the profile on your first device: on some versions a config
backup via the API needs more permissions, and on multi-VDOM `scope=global` needs global access.

## Run locally

```bash
cp .env.example .env
docker compose up -d --build
```

Open http://localhost:8081.

Tests:

```bash
docker compose --profile test run --rm --build test
```

## Structure

- `app/fortiparse.py`: parser, serializer and CLI merging.
- `app/objects.py`: addresses, services and interfaces as sets.
- `app/checks.py`: all checks. `app/catalog.py`: the list for the checklist.
- `app/remediate.py`: change script, rollback, change plan and corrected config.
- `app/ai.py` and `app/anonymize.py`: OpenRouter and anonymisation.
- `app/hitcounts.py`: hit counts from the FortiGate REST API.
- `app/collector/`: the collectors for Windows (`.ps1`), macOS (`.command`) and Python (`.py`).
- `app/templates/view.html`: the output page (preview plus download).
- `app/brand.py` and `app/static/netnordic-logo-*.png`: branding.

Versions follow [Semantic Versioning](https://semver.org). Changes are listed in [CHANGELOG.md](CHANGELOG.md).
