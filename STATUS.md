# ENFORIX — Project Status

**Product:** ENFORIX by AMETECS — standalone endpoint security, policy enforcement & compliance
**Last updated:** 2026-12-09 05:30 IST — Milestone 2 in progress; client evaluation pack delivered.
**Executive report:** `docs/status-report/report.html` (PDF in project files). It supersedes the tables below where they differ: desktop app + wizard, Device Installation/privacy adapters, TPM key, trial, evaluation licence, PC details and Installation ID are now BUILT/BUILT+TESTED.
**Read this first** when resuming work. Update it at every milestone.

## Status legend

| Code | Meaning |
|---|---|
| **VERIFIED-WIN** | Implemented and validated on a Windows test machine (none yet) |
| **IMPL-TESTED** | Implemented; logic covered by automated tests on Linux; Windows behaviour **not verified** |
| **IMPL** | Implemented, compiles (incl. `GOOS=windows`), not yet exercised by tests |
| **PARTIAL** | Some of the requirement implemented; gaps listed |
| **MODEL-ONLY** | Policy model/reporting exists; no enforcement adapter (reported UNSUPPORTED) |
| **NOT STARTED** | Nothing yet |
| **BLOCKED** | Needs access, credentials or an approval |

> Windows CI (Windows Server 2025, GitHub Actions) now passes install, service, IPC, admin auth, Banking enforce registry values + readback, App Control audit deployment, rollback, exception expiry, uninstall gate and clean removal (docs/TEST-REPORT.md). Still NOT validated: Windows 10/11 client editions, real USB devices, real browser blocking, UI flows. See `docs/WINDOWS-BUILD-AND-TEST.md`.

## Environment & decisions

- Stack: **Go** for everything (user-confirmed 2026-12-08). PostgreSQL 16 for the Licence Manager; SQLite (pure-Go `modernc.org/sqlite`) on endpoints. See `docs/ARCHITECTURE.md` ADRs.
- Repository: github.com/ametecsindia/enforix (private), branch `main`.
- SmartEPT: **no access**. Nothing reused; nothing modified. Phase 1 assessment BLOCKED.
- Keys: development licence key only (public half in `cmd/*/issuer_keys.pem`). Production keys: not generated.

## Feature matrix

### Endpoint — core

| Feature | Status | Where | Notes |
|---|---|---|---|
| Unified versioned policy engine (precedence, scope, validity, audit mode) | IMPL-TESTED | `pkg/policy` | Deterministic precedence; mandatory > exception > rules > default allow |
| Control catalogue with honest enforcement classification | IMPL-TESTED | `pkg/policy/catalog.go` | Single source for UI/report/website claims |
| Policy validation & conflict detection | IMPL-TESTED | `pkg/policy` | |
| 8 built-in templates, versioned, with limitations | IMPL-TESTED | `pkg/policy/templates.go` | Not validated against any bank checklist |
| Safe pipeline Validate→Preview→Backup→Apply→Verify→Commit/Rollback | IMPL-TESTED | `pkg/engine` | Readback mismatch triggers rollback |
| Never overwrite foreign GPO/MDM values (conflict → REVIEW) | IMPL-TESTED | `pkg/engine/regapply.go` | |
| Drift repair & exception expiry (no polling; wakes at next expiry) | IMPL-TESTED | `engine.Reconcile` | |
| Temporary/permanent exceptions with approver from Windows identity | IMPL-TESTED | `pkg/agent` | 15m…24h, custom, permanent |
| Rollback to previous approved version | IMPL-TESTED | | |
| Emergency recovery (removes only ENFORIX values, audited, reason required) | IMPL-TESTED | | |
| Tamper-evident local log (SHA-256 chain, signed checkpoints, retention prune) | IMPL-TESTED | `pkg/store` | Tamper-evident, not tamper-proof |
| Trusted clock (rollback can't extend exceptions/licences) | IMPL-TESTED | `store.Now` | |
| Device identity key (ECDSA P-256, DPAPI machine-protected) | IMPL | `pkg/devkey` | TPM-backed key: NOT STARTED |
| Windows service (SCM, recovery-friendly exit codes, console mode) | IMPL | `cmd/enforix-service` | Install/ACL steps in Windows guide |
| Authenticated IPC (named pipe, token-derived roles, service-side authz) | PARTIAL | `pkg/ipc` | Authz logic IMPL-TESTED; pipe/impersonation code IMPL only |
| Admin CLI `enforixctl` | IMPL | `cmd/enforixctl` | |
| Desktop UI (22 pages) + 20-step setup wizard | WINDOWS CI | `desktop/ui`, `cmd/enforix-desktop` | Loopback-served UI; Windows CI (Server 2025) renders the menu and clicks the full first run (sign-in, recovery key, 20 steps, certificate) on WebView2 158 and Beta/Dev 160 (`packaging/ci/firstrun.ps1`). Not run on a physical Windows 10/11 PC by CI |

### Endpoint — controls

| Control | Status | Mechanism |
|---|---|---|
| USB storage / SD / CD-DVD / MTP: block, read-only, audit | IMPL-TESTED | Removable Storage Access GPO registry values |
| USB functional probe (PASS only on observed denial) | IMPL | needs Windows check whether policy applies to LocalSystem |
| Approved-device-only (VID/PID or instance ID; serial alone cannot be enforced) | IMPL-TESTED + Windows CI (registry values) | Device Installation Restrictions, layered allow/deny |
| Bluetooth adapters, USB tethering, printers, scanners | IMPL-TESTED + Windows CI (registry values; no real device) | Device Installation Restrictions classes/compatible IDs. Bluetooth file transfer (OBEX): PLANNED |
| Webcam / microphone | IMPL-TESTED + Windows CI (camera values) | AppPrivacy + device-wide ConsentStore Deny |
| Application control (block named apps, remote-access tools, MSI installers, WSH scripts) | IMPLEMENTED (Linux tests only, NOT VERIFIED ON WINDOWS) | App Control for Business deny policies (enforce + audit), DisableMSI, WSH Enabled=0. VPN apps and PowerShell not covered |
| Website block/allow by domain & category (Chrome, Edge) | IMPL-TESTED | URLBlocklist/URLAllowlist |
| DoH bypass prevention (Chrome, Edge) | IMPL-TESTED | DnsOverHttpsMode=off |
| Unmanaged browser detection | IMPL-TESTED | posture WEB-BYPASS-001 |
| Media control (streaming services blocked, Meet/Teams/SmartDCM untouched) | PARTIAL | service-domain blocking only; per-capability controls MODEL-ONLY |
| Channel DLP: cloud storage/file sharing/personal webmail sites | IMPL-TESTED | via web categories |
| Screen-capture prevention, clipboard | UNSUPPORTED (by design for now) | no reliable mechanism identified |
| Firewall rule management | NOT STARTED | assessment only |

### Endpoint — posture & reporting

| Feature | Status |
|---|---|
| Posture: OS lifecycle, patches, WU service, AV/RTP/definitions, firewall, BitLocker+recovery protector, Secure Boot, TPM, password & lockout policy, screen lock, local admins, guest, RDP/NLA, time sync, event log | IMPL-TESTED (classification) / IMPL (collection script) |
| Hardware & software inventory collection | IMPL (in posture facts; no UI/report page yet) |
| Endpoint assessment report: PDF (branded), CSV, signed `.enfxevidence` | IMPL-TESTED |
| Uninstall protection: only the ENFORIX administrator (app authorisation, 15 min, single use) or the recovery key (`UNINSTALLKEY`) allows MSI uninstall; teardown still leaves enforcement first | IMPL-TESTED (Linux unit test; MSI custom action NOT VERIFIED on Windows) |
| Client handover pack (MSI + evaluation licence + one-page guide + auditor notes, `packaging/handover/build.sh`) | BUILT 2026-12-09 06:40 IST; NOT VERIFIED on Windows |
| Docs: ADMIN-GUIDE, CUSTOMER-PORTAL-GUIDE, SERVER-DEPLOYMENT (incl. rollback), KNOWN-LIMITATIONS, SECURITY-REVIEW, status report PDF | WRITTEN |
| Client branding on all reports, installation certificate and Consolidator: client logo (PNG/JPEG ≤512 KB, normalised, stored only on the PC, carried in signed evidence) + company name in the header; "Powered by ENFORIX by AMETECS" footer with shield. Set in wizard step "Organisation and PC details" and Settings; consolidator `-logo` | IMPL-TESTED (Linux) |
| 13 focused report types (device, application, internet, data protection, antivirus/Windows security, account security, exceptions, security events, administrator audit, software and hardware inventory, service health, control mapping): PDF + CSV + signed evidence, desktop selector, `enforixctl report -type` | IMPL-TESTED (e2e renders every type). Control mapping uses requirement themes + existing ISO 27001 refs; NO bank clause numbers until a bank checklist is supplied. Security events show only what ENFORIX records itself. Consolidator accepts only the full assessment |
| Audit Consolidator (signature, licence binding, duplicates, stale, missing, other-org, policy drift; PDF+CSV) | IMPL-TESTED |
| Policy export/import `.enfxpolicy` (trust = same Ametecs-licensed customer) | IMPL-TESTED |

### Licensing & commercial

| Feature | Status |
|---|---|
| Signed device-bound licence, client verification, states, reminders, grace | IMPL-TESTED |
| Licence Manager API: activation, refresh, release, offline activation/renewal/release | IMPL-TESTED (PostgreSQL) |
| Plan feature locking on the PC (signed licence field `plan`: Starter = device/web control, posture, PDF reports; Business adds application control, banking templates, Consolidator evidence, offline activation; Enterprise adds policy import/export as own templates; no plan or trial = Business, unknown = Starter). Locked features show "Available in the … plan" | IMPL-TESTED (tests/e2e/plan_test.go, pkg/licence); CI licence is Enterprise |
| Concurrency-safe seat allocation (40 parallel → exactly 10 of 10) | IMPL-TESTED |
| Replay protection, idempotent retry, device-key proof | IMPL-TESTED |
| Subscription/activation state machine | IMPL-TESTED |
| Renewal (+co-termination), revoke, transfer | IMPL-TESTED |
| GSTIN checksum, CGST/SGST/IGST in paise | IMPL-TESTED |
| Orders, invoices, payment webhook (HMAC, idempotent) | IMPL-TESTED in Customer Portal, SANDBOX gateway only. Credit notes and a real gateway: NOT STARTED |
| ENFORIX Central staff console (password + optional TOTP MFA, roles owner/admin/support, CSRF, lockout; customers incl. edit/suspend and portal users; subscriptions: grant, renew, extend, change PCs, new codes, revoke; PCs: revoke/transfer, extend trial; trials incl. owner reset; orders with manual payment recording + GST invoices; support tickets; offline activation; releases/update status; reports + CSV exports; audit search; pricing; system health; staff role/password/MFA management) — see docs/CENTRAL-GUIDE.md | IMPLEMENTED, tested on Linux + PostgreSQL (server/central/admin_test.go, server/licensing/admin_test.go). Deployed build 5e3d02c; this version needs the server update in deployment/ametecs/CENTRAL-UPDATE.md |
| Customer Portal (sign-up with e-mail verification, one organisation per company domain, trial download zip = MSI + trial code, buy with CGST/SGST or IGST, sandbox checkout through the same HMAC-signed idempotent webhook a real gateway uses, paid subscription via Licence Manager API with approved_by=payment:<id>, invoices + PDF, PCs list / free a licence / new code, offline activation, support tickets, tenant isolation) | IMPLEMENTED, tested on Linux + PostgreSQL (server/portal). Payments SANDBOX ONLY: no real gateway connected; sandbox invoices say "NOT A TAX INVOICE" and use SBX/ numbers. Supplier GSTIN and SAC 997331 need confirmation by Ametecs accounts. Not deployed |
| Public website enforix.in (home, features generated from the control catalogue, pricing, privacy, about; SEO: canonical, OG, JSON-LD, sitemap, robots; mobile layout) | IMPL (`cmd/enfx-site`, docs/WEBSITE.md). Not published: needs approval, Windows verification and legal review |
| Update service & signed manifests | IMPL-TESTED (`pkg/update`, dev update key; production key + updates.enforix.in hosting pending) |
| MSI installer (branded: welcome, EULA, ENFORIX administrator, finish; ARP icon/publisher/address/websites; silent properties) | BUILT with wixl; screens checked under Wine only, NOT VERIFIED ON WINDOWS. Code signing BLOCKED (no certificate) |
| Signed software updates (Ed25519 update key, SHA-256 + size pinned MSI, no downgrades, online + offline folder) | e2e-tested on Linux; production update key 9a4352d89348ce33 embedded; updates.enforix.in live (no release published: the app reports "latest"); Windows CI calls the live server; msiexec hand-off NOT VERIFIED ON WINDOWS |
| ENFORIX administrator account per PC (service-enforced; Windows admins read-only once it exists; PBKDF2 + lockout) | WINDOWS CI (MSI-created admin, sign-in, uninstall gate). Installer password refused (<10 chars) is now explained in the app's setup wizard |
| Password recovery: printable recovery key (offline), e-mailed code relayed by licence server (SMTP) | IMPLEMENTED; SMTP credentials not yet provided (mail disabled until ENFX_SMTP_PASSWORD_FILE is set) |
| Installation certificate PDF (Desktop + ProgramData, restricted ACL, no secrets) | WINDOWS CI (created at the end of the first run; checked not to contain password or recovery key) |

## Documentation deliverables (§46)

| # | Document | Status |
|---|---|---|
| 3 | System Architecture | `docs/ARCHITECTURE.md` (draft, implemented scope) |
| 4–5 | SmartEPT reuse assessment / gap analysis | BLOCKED (no access) — `docs/ACCESS-AND-APPROVALS.md` |
| 6 | Threat model | `docs/THREAT-MODEL.md` |
| 9 | API specification (Licence Manager) | `docs/API.md` |
| 10 | Licensing business logic | `docs/LICENSING.md` |
| 11 | Key management | `docs/KEY-MANAGEMENT.md` |
| 12 | Windows enforcement architecture + build/test | `docs/WINDOWS-BUILD-AND-TEST.md` |
| 22–24 | Server deployment / backup / rollback | `docs/SERVER-DEPLOYMENT.md` (systemd) + `deploy/docker/README.md` (compose); not executed |
| 25 | Testing & QA report | `docs/TEST-REPORT.md` |
| — | Milestone 1 report | `docs/MILESTONE-1-REPORT.md` |
| 27 | Known limitations | `docs/KNOWN-LIMITATIONS.md` |
| 7 | Regulatory mapping | `docs/REGULATORY-MAPPING.md` (RBI MD-ITGRCA 2023, RBI CSF 2016, CERT-In 2022, DPDP Rules 2025) |
| — | DB schema | `docs/DB-SCHEMA.md` (generated from migrations) |
| — | User guides | `docs/ADMIN-GUIDE.md`, `docs/USER-GUIDE-EMPLOYEE.md`, `docs/CUSTOMER-PORTAL-GUIDE.md`, `docs/TROUBLESHOOTING.md` |
| — | SBOM | `docs/SBOM.md`, `docs/sbom.cdx.json` |
| — | Checklists | `docs/HARDENING-CHECKLIST.md`, `docs/RELEASE-CHECKLIST.md`, `docs/windows-test/` |
| — | Capacity / cost | `docs/CAPACITY-MODEL.md` |
| — | Requirements traceability (SRS) | `docs/SRS-TRACEABILITY.md` |
| — | PRD | not written separately: the Blueprint PDF (v1.0) is the product requirement; scope decisions are in this file |

## Next actions (priority order)

1. Windows test VM: run `docs/WINDOWS-BUILD-AND-TEST.md` test matrix; fix findings.
2. Desktop UI (WebView2) + first-time wizard on top of existing IPC commands.
3. Device Installation Restrictions adapter (approved devices, Bluetooth, USB network, printers).
4. ~~App Control for Business adapter~~ done; validate on Windows 11 and Windows 10 test PCs (CiTool and WMI paths).
5. Central Admin + Customer Portal + website; payment gateway (sandbox only).
6. ~~MSI installer~~ and ~~signed update manifests~~ built; remaining: code-signing pipeline (certificate), updates.enforix.in hosting, test on Windows 10 and 11.
7. Regulatory mapping from primary RBI/CERT-In/DPDP sources.
