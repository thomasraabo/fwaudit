# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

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
