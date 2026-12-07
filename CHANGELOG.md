# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

## [1.5.2] - 2026-12-07

### Changed
- Findings and the best practice checklist are grouped in foldable categories, closed by default in the web view.
  Each category heading shows its findings per severity (or passed/failed checks). "Expand all" / "Collapse all"
  buttons; links from "Fix first" open the right category. Exported HTML/PDF reports show everything unfolded.
- The checklist uses the same category order as the findings.

## [1.5.1] - 2026-12-07

### Fixed
- Generated fixes used the setting name `ssl-ssl-profile`; the FortiOS name is `ssl-ssh-profile`. The FortiGate
  rejected the line, so IPS was added without SSL inspection. Because the existing profile was read from the wrong
  name too, a policy that already had a profile such as deep-inspection could have been changed to
  certificate-inspection. The overview's deep-inspection count was also always zero.
- New test: every setting name in every generated fix must be on a list of verified FortiOS keys.

## [1.5.0] - 2026-12-07

### Added
- Live FortiSwitch port analysis (from the switch status the collector already fetches), combined with the
  switch configuration and the APs' LLDP data:
  - WRT-012: FortiAPs connected at less than 1 Gbit/s, with the switch and port they sit on.
  - WRT-013: multi-gigabit FortiAPs on 1 Gbit/s ports.
  - SWR-002: ports running at half duplex.
  - SWR-003: gigabit ports that have linked at 10/100 Mbit/s (AP ports are reported under WRT-012).
  - SWR-004: PoE budget at 80 % or more.
  - SWR-005: unused ports that are enabled in the configuration, with an optional fix that shuts them down.
  - SWR-006: switches of the same model on different firmware.
- Report: full-width tables with each AP's uplink speed and switch port, and per switch the ports in use,
  slow/half-duplex ports and PoE use against the budget. The AI also gets these figures.

## [1.4.2] - 2026-12-07

Live data checked against real monitor answers from a FortiGate 7.6.9 with FortiAPs and FortiSwitches.

### Added
- WRT-011: FortiAPs running an older firmware branch than the FortiGate (e.g. FortiAP 7.0 on FortiOS 7.6).
- Rogue APs: FortiOS's own fake-AP flag counts as an evil twin; on-wire rogues show security, signal and when they
  were last seen.

### Fixed
- Only radios in AP mode are analysed (FortiOS also lists "Monitor", "Virtual Lan AP" and "Not Exist" radios).
- The AP model is taken from the firmware string, as the monitor API has no model field; the firmware check
  compared different models before.
- Band detection reads the suffix first ('802.11ac-2G' is 2.4 GHz, '802.11a' is 5 GHz).
- Client band and signal figures count user devices only; IoT SSIDs and mesh backhaul links are reported
  separately, so a house full of 2.4 GHz IoT devices no longer looks like a band steering problem.
- Rogue APs that FortiOS reports as no longer heard ("dead") do not trigger the evil-twin check; on-wire ones are
  still reported, as medium, with when they were last seen.

## [1.4.1] - 2026-12-07

Tuned against real FortiOS 7.4 and 7.6 backups.

### Fixed
- The "everything in the configuration" list counted thousands of sections on FortiOS 7.6 (one per IoT/OT
  detection rule and replacement message). Such families are now grouped (e.g. "system replacemsg …").
- WIFI-009 flagged every locally bridged SSID. It now only flags SSIDs bridged without a VLAN (clients land on
  the access points' own network), and rates it medium for guest SSIDs.
- WIFI-004 no longer asks for 802.1X on IoT SSIDs (devices that cannot do 802.1X).
- SFP uplink ports on FortiSwitches are no longer counted as access ports.
- ADM-001: HTTP on an internal interface with the HTTPS redirect enabled is rated medium with an accurate
  explanation (logins are already encrypted). Telnet, and HTTP on WAN, stay high/critical.
- WRT-006 accepts the European 2.4 GHz channel plan 1/5/9/13 as well as 1/6/11.

### Verified
- The macOS collector runs under bash 3.2 (the version shipped with macOS): login, token, port detection,
  live data, save-only and upload.

## [1.4.0] - 2026-12-06

### Added
- **Wi-Fi (FortiAP)**: 12 checks on SSIDs and AP profiles: WEP, open SSIDs, WPA/TKIP, PSK on staff SSIDs,
  guest client isolation, guest Wi-Fi reaching internal networks, PMF, WPA3, local bridging, unencrypted AP
  management, AP admin password and rogue AP detection (WIDS).
- **FortiSwitch**: switch admin password, 802.1X/NAC on access ports, loop protection, DHCP snooping, storm
  control and access ports in the default VLAN.
- **SD-WAN, ADVPN and routing**: health checks and SLAs, unmonitored members, single probe targets, missing rules,
  single link, ADVPN hub authentication, DPD on ADVPN tunnels, BGP without authentication, open BGP neighbor-range.
- **Live data**: the collectors also fetch FortiAP, Wi-Fi client, rogue AP and FortiSwitch status from the monitor
  API. fwaudit checks for offline APs and switches, mixed AP firmware, foreign APs broadcasting your SSIDs (evil
  twin), unauthorised APs on the wired network, busy channels, overlapping 2.4 GHz channels, noise, overloaded
  radios, weak client signal and too many 2.4 GHz clients. Client MAC/IP addresses, host names and user names are
  dropped on parsing and never stored or shown. A live data file can also be uploaded by hand.
- Report overview with SD-WAN members and health checks, ADVPN role, BGP, SSIDs, switches, live status and a list
  of every configuration section that was analysed. All of it is also given to the AI (SSID names anonymised).
- The checklist shows checks for features that are not configured as "not in use" instead of "passed".

## [1.3.0] - 2026-12-06

### Added
- "Top 5 actions" card near the top of the report when the AI analysis has run: five numbered actions with
  Why, How, effort (low/medium/high) and related checks and NIS2 areas. Also in the HTML and PDF reports.

### Fixed
- Collector login failed on FortiOS 7.6 and later, where the web GUI logs in via `POST /api/v2/authentication`
  (JSON) and `/logincheck` no longer exists. The collectors now use the new login first and fall back to
  `/logincheck` on older versions. They understand the new cookies (`session_key_*`, `ccsrf_token_*`),
  post-login disclaimers, two-factor, lockout and forced password change, and log out with
  `DELETE /api/v2/authentication`.

### Changed
- The AI prompt now asks for exactly five top actions and sets strict length limits for every text field.
- Every AI answer is cleaned before it is shown: the model's remarks about itself ("Now producing the final
  JSON", sentence counts, reasoning) are removed, the management summary is capped at 5 sentences, the
  architecture at 4 (shown as bullet points), and long fields are shortened.
- Quick wins are shown as a checklist.

## [1.2.2] - 2026-12-05

### Fixed
- The collectors could not connect to FortiGates whose web GUI runs on another port than 443 (admin-sport),
  e.g. 8443. When no port is given and 443 does not answer, they now find the port themselves: from the redirect
  on port 80, otherwise by trying 8443, 4443 and 10443. Connection errors now point at the port and allowaccess.

## [1.2.1] - 2026-12-05

### Added
- The collectors (Windows, macOS, Python) can log in with an admin username and password, like the web GUI,
  instead of an API token. They log out again when done. Login is now the first choice when run interactively.
- AI analysis automatically tries other free models (OpenRouter's free router first) when the chosen ones are busy
  or gone, up to 6 models and 150 seconds. A used-up daily free limit is reported straight away.
- Settings has real dropdowns with every free model, plus a field for any OpenRouter model id.

### Changed
- Output pages no longer download the file automatically; use the *Download file* button.
- New default models: `nvidia/nemotron-3-ultra-550b-a55b:free` with `openrouter/free` as fallback. The earlier
  defaults were removed from OpenRouter's free list and are switched over automatically.
- Only real free variants (`:free`) and the free router are listed as free models.

### Fixed
- The interactive collector question "Upload the result to …?" showed an empty address on Windows.
- Windows blocked `.\fwaudit-collect.ps1` because of the default execution policy. The Windows download is now
  `fwaudit-collect.cmd`, which you double-click; it runs the embedded PowerShell script with
  `-ExecutionPolicy Bypass` for that run only. The plain `.ps1` is still available.

## [1.2.0] - 2026-12-05

### Added
- Every output button (HTML report, PDF, change script, rollback, corrected config, change plan, CSV, JSON) now
  shows the result on a page in the tool and downloads the file at the same time. Text outputs have a Copy button.
- Real PDF report generated on the server (WeasyPrint) with the NetNordic cover page and page numbers.
- Collector for Windows (`fwaudit-collect.ps1`, built-in PowerShell) and macOS (`fwaudit-collect.command`,
  built-in bash and curl). Nothing to install. Both ask for the details when run without parameters.

### Changed
- The whole tool is now in English: user interface, findings, checklist, NIS2 areas, change script, change plan,
  CSV/JSON, AI prompt and answers, collectors, documentation and code comments.
- The settings page moved from `/indstillinger` to `/settings` (the old address redirects).
- The installer clones the public repository over HTTPS, so no deploy key is needed.

## [1.1.0] - 2026-12-05

### Added
- NetNordic branding: logo, colours (navy and orange) and Arial throughout the tool.
- The report has a NetNordic-style cover page, a three-column management overview and a footer with page numbers
  when printed to PDF.

## [1.0.0] - 2026-12-05

### Added
- Upload of FortiGate and FortiManager configuration (CLI), including multi-VDOM.
- 48 checks across rule base, administration, logging, security profiles, VPN, system and housekeeping, each with an
  explanation, NIS2 area (Article 21(2)) and best practice reference.
- Shadowed policy analysis based on real IP and port sets.
- Score, "Fix first", NIS2 overview and best practice checklist (passed and failed).
- Change script, rollback, corrected full config and change plan. Fixes marked Safe, Needs review or Manual.
- Status and note per finding, customer/consultant/change number on the report.
- Comparison with a previous config.
- Hit counts from the FortiGate REST API: policies without hits and stale policies.
- AI recommendations via OpenRouter with anonymisation (normal and strict) and a fallback model.
- Export: HTML report (print to PDF), CSV and JSON.
- Collector script that fetches config and hit counts directly from the firewall.
- 59 tests.
