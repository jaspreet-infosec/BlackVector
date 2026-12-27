# BLACK VECTOR 3.1 | Black Ops — Quick Web

**Web-first security assessment workbench** · Intelligence. Security. Control.

Developed by **[JASPREET](https://github.com/jaspreet-infosec)**.

> Review build for authorized security assessments. Includes bounded diagnostics, offline evidence analysis and reviewer-managed findings. It is not an automated exploitation framework and does not certify the security of a target. The new backend unit tests pass; the Qt GUI remains unverified in the build environment.

## What's new

- 15 main workspaces, with Web, Network, Application, API and Vulnerability Intelligence separated.
- New URL-first Web Assessment with ten graphical category buttons, direct response analysis, summary metrics, filters and full PDF export. File selection and engagement attachment are removed from this page. Other workspaces keep their existing optional imports and project records.
- Offline cookie attributes, selected HTTP policies, OpenAPI/Swagger declarations and SPF/DKIM/DMARC evidence review.
- OSV explicit package-version correlation from CycloneDX SBOMs; curated exact technology/version-to-CVE cross-reference; CISA KEV catalog viewer; ZAP and SARIF summary imports.
- SQLite Engagement Manager with isolated project scope, reviewer findings, remediation status, evidence deduplication and SHA-256 integrity checks, and 15 broad web security review controls.
- Consolidated engagement register and navy/white PDF report, including a chart of reviewer-confirmed findings. PDF includes the evidence register and hashes, not the full attached evidence payloads.
- Local executable availability Tool Manager. Existing Black Ops palette, 20 themes, six workspace presets, typography controls, vault compatibility, interactive POSIX terminal and telemetry retained.
- Updated developer attribution: **Developed by JASPREET**.

## Install and run

Python 3.10+ recommended. Linux users may need their distribution's Python venv package and Qt desktop runtime libraries. Extract into a new folder, not over a previous installation.

```bash
cd BLACK_VECTOR
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

Windows PowerShell:

```powershell
cd BLACK_VECTOR
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Run as a normal user. Terminal sessions inherit application privileges. The embedded terminal uses POSIX PTY and pyte; Windows uses a native console fallback. ICMP checks require the system `ping` executable. DNS needs a working resolver. No external scanner or API credential is required for offline imports.

## Optional engagement management

1. Open **Engagement Manager → New engagement**. Enter a project name, authorized scope and exclusions. This is a recorded scope statement, not automatic network enforcement.
2. Select the project. Open Network, Application, API or Vulnerability Intelligence, select a module, and run a bounded check or import a redacted evidence file. The simplified Web Assessment works independently and does not require a project.
3. Click **Add to engagement**, select the project and save the structured result. Evidence is hashed and identical payloads deduplicated per project. Inspect an item under the Evidence tab to verify its stored hash.
4. In Findings, create a finding with title, asset, severity, verification status, evidence and remediation. Use **Edit selected** to update status and remediation. Confirmation requires evidence text; this is a reviewer decision, not automatic validation.
5. In Coverage, record the review status and notes for relevant controls. The broad checklist is inspired by web security testing categories; it is not an exhaustive OWASP checklist or an automatic compliance test.
6. Select **Build consolidated PDF** or **Export register JSON**. Counts reflect reviewer-confirmed findings only; unverified and false-positive records are retained separately.

## Web Assessment

1. Enter one HTTP(S) website URL (HTTPS is the default if omitted).
2. Confirm that you are authorized to assess it, then select **CHECK WEBSITE**.
3. Select any of the ten category buttons. Switching categories does not send another request.
4. Use the result search, Copy category, Export category (JSON/CSV), or Create full PDF.

| Category | Behavior |
|---|---|
| Overview | HTTP status, entered host, scheme, service port and TLS protocol. |
| Subdomains | Entered hostname and scope only; no enumeration. |
| Port Analysis | The connected web TCP service; other ports and UDP are not tested. State buttons never misrepresent untested ports as closed. |
| Technology Stack | Server and X-Powered-By declarations when present; unverified claims, not full fingerprinting or CVE matching. |
| IP & DNS | Host identity and a shortcut to the existing explicit DNS lookup. GeoIP is not automatically performed. |
| Email Security | Select Check SPF / DMARC for the exact domain entered; independent DNS queries, no mailbox discovery. DKIM and MX are not checked here. |
| HTTP & TLS | Selected header presence, CORS observations and negotiated TLS with certificate verification. |
| Cookie Security | Secure, HttpOnly, SameSite, scope and lifetime attributes; names and values are discarded. |
| API Security | Response media type and CORS reference; no endpoint discovery or authorization testing. |
| Findings | Configuration review candidates, not confirmed vulnerabilities. |

The primary check makes one ordinary HEAD request. It does not follow redirects, crawl, send authentication or probe vulnerabilities. A missing header or cookie is not automatically a vulnerability. No automatic subdomain enumeration, broad remote port scans, live Wappalyzer, target-specific CVE matching or automated injection testing is provided. The independent Network, API, Application and Vulnerability Intelligence workspaces retain their previous bounded checks and import tools. No evidence file is required in Web Assessment.

### Try the other workspaces offline

The `examples/` directory contains fictional fixtures for optional imports in the other workspaces. See `examples/README.md`. For example, use Network Assessment → Nmap report to review port states, or Vulnerability Intelligence → technology cross-reference to review curated advisory matches.

## Network Assessment

- Target ping: one selected IPv4/IPv6 address, one echo request; no response does not prove a host is offline.
- TCP reachability: one entered address and one service port; open, refused or indeterminate. No ranges or automated sweeps.
- Local TCP/UDP inventory: OS-reported listeners/bindings and PIDs, subject to OS permissions. Local UDP binding is not remote reachability evidence.
- Local network information: addresses, netmasks, interface state and MTU.
- DNS, name servers, IP/GeoIP and Nmap XML evidence import.

For active checks enter the specific authorized target, confirm authorization and run the selected check. Authorization acknowledgement is not a substitute for actual permission. Port filters count result records and never fabricate missing individual ports from aggregate Nmap entries. JSON, CSV, copied results and PDFs include all rows, not just visible filtered rows.

## Application, API and Vulnerability Intelligence

Application Assessment provides CycloneDX software inventories, OSV explicit-version correlation, the KEV catalog, imported scanner summaries, API contract analysis, technology and asset evidence. API Security groups contract, response metadata, cookie and header policy reviews. Vulnerability Intelligence groups advisory and scanner evidence with component inventories. The Engagement Manager tracks reviewer conclusions and coverage.

SQL injection, XSS, broken access control, data exposure and other complex vulnerabilities require authorized validation and human review. The coverage checklist and imported findings support recording that work; this build does not automatically exercise injection payloads, extract database contents, bypass authentication, harvest personal emails, or perform aggressive/stealth/bulk scans. It does not provide live Wappalyzer, NVD, EPSS, Subfinder, Assetfinder, theHarvester, Dmitry or other external API/executable orchestration, complete CVSS calculation, automated lab testing, asset maps, screenshot attachments or a full report designer. The Tool Manager reports executable presence, not tool versions or successful execution.

## Reports and evidence

**Create full PDF** in Web Assessment exports all available category results and limitations. **Create PDF report** in other workspaces exports the current result set; **Build consolidated PDF** in Engagement Manager exports the selected project's findings, coverage, severity chart and evidence hash register. Review every report before release. Reports use a navy/white palette, linked index, PDF bookmarks, repeated table headers, page numbers, timestamps, reviewer notes and recommendations. The report viewer opens saved PDFs in the system viewer. See `preview/BLACK_VECTOR_3.0_Sample_Report.pdf` for a generated fictional example.

Evidence files are limited to 2 MiB and results to 10,000 rows. CSV export guards against spreadsheet formula injection. Structured evidence attached to an engagement must have string column names and rows of strings of equal width. Project storage at `data/engagements.sqlite3`, exported files, logs and notes are local plaintext. Hash checks help detect accidental modification but do not provide signed or tamper-proof storage. Do not commit sensitive evidence, private keys, passwords, actual cookies, client data or vault contents. Back up project storage securely.

## Existing workspaces and controls

- Command Center: real local CPU/RAM/network telemetry, disk/vault metrics and shortcuts.
- Secure Vault: existing encryption/decryption compatibility format. Preserve original vault and salt, and independently review the legacy crypto format before sensitive use.
- Terminal Ops: local POSIX PTY, tabs, keyboard input, ANSI colors, copy/paste, interrupt, native terminal and save visible screen. No remote shell or automatic command macros. Full terminal application compatibility is not guaranteed.
- System Intelligence: OS, hardware, memory, disk, interfaces, sensors and application diagnostics. Unsupported sensors shown as unavailable.
- Audit Activity and Operator Notes: local records and notes.
- Settings: Black Ops default, 20 palettes, six workspace presets, custom themes, interface layouts, adjustable 11–28 px fonts, saved preferences and About. Ctrl+K opens the command palette; Ctrl++/Ctrl+-/Ctrl+0 adjust/reset font when focus is outside the terminal.

## Screenshots and verification

```bash
python -m unittest discover -s tests -v
python verify_local.py
python capture_screenshots.py
```

The screenshot utility is configured for 55 views, including 15 pages, 5 themes and 35 module views. It does not run external checks. Actual screenshots must be generated on a system with Qt; none are fabricated or bundled. Use a clean demo installation, review the files for sensitive data, then add selected screenshots to a README gallery. The verification script runs a separate temporary application copy and synthetic vault checks.

The delivery environment passed 85 available-backend tests (including actual local HTTP/TCP and PTY tests), Python compilation and generated PDF checks. PySide6 was unavailable, so GUI startup and embedded terminal rendering, font/layout behavior, full vault roundtrip, Windows/macOS compatibility, screenshot capture and live external integrations are not certified. Check `tests/TEST_RESULTS.txt`. If a page cannot initialize, inspect `logs/acds.log`; verify dependencies are installed in the same virtual environment.

## Project structure

- `main.py`, `ui.py`, `legacy_ui.py`: entry point, shell and compatibility UI.
- `web_quick.py`, `web_quick_ui.py`, `assessment.py`, `assessment_ui.py`, `intelligence.py`: bounded diagnostics, evidence modules and graphical workspaces.
- `engagement.py`, `engagement_ui.py`: SQLite storage, reviewer controls and tool manager.
- `assessment_pdf.py`, `report_ui.py`: navy/white reporting.
- `terminal_session.py`, `terminal_ui.py`: local terminal.
- `appearance.py`, `tactical.py`, `system_inventory.py`: personalization and system data.
- `modules/`: existing backend compatibility files. Legacy intrusive launchers are not exposed by the new workspaces.
- `examples/`, `preview/`, `tests/`: synthetic fixtures, sample PDF and tests.

**Developed by JASPREET** · [GitHub](https://github.com/jaspreet-infosec)
