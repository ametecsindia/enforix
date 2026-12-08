# ENFORIX — Milestone 1 development report (09 Dec 2026)

## 1. What I assessed
- The ENFORIX Product Blueprint v1.0 (37 pages) and the master instruction, in full.
- Supplied logo and shield artwork (used byte-for-byte unmodified; SHA-256 recorded in git).
- Current Microsoft Windows 11 servicing dates (learn.microsoft.com release information, retrieved 2026-12-08).
- **Not assessed:** SmartEPT Agent source and Ametecs servers — no access was available (see §10).

## 2. What I implemented
A working security core and licensing backend, with Windows executables that compile:
policy engine with 8 templates; safe apply/verify/rollback/recovery engine; Windows removable-storage and
Chrome/Edge web enforcement adapters; tamper-evident local store with trusted clock; Windows posture assessment;
signed endpoint evidence with branded PDF/CSV; Audit Consolidator; device-bound signed licensing; Licence Manager API
on PostgreSQL with concurrency-safe seats, online/offline activation, renewal, release, revoke and GST helpers;
Windows service, authenticated named-pipe IPC with token-derived roles, `enforixctl` admin CLI, consolidator CLI, key tool.

## 3. Source files
71 tracked files, ~7,700 lines of Go across 21 packages, plus docs and deployment drafts. Git: `80ac908`, `ffca8eb` on `main`.

## 4. Reused SmartEPT components
None. Nothing in SmartEPT was read, copied or modified.

## 5. Architectural decisions
Go everywhere (approved); documented Windows/browser policy mechanisms instead of hooks/drivers; typed signed
envelopes; ECDSA P-256 device keys (TPM-ready); row-lock seat allocation; policy sharing trusted via same-customer
licences; never overwrite another system's policy; Windows-token roles enforced in the service; expiry never
unprotects. Details: `docs/ARCHITECTURE.md` ADR-001…011.

## 6. Security controls implemented
Signature/type/key-ID checks; device binding; replay protection; idempotent activation; rate limits and body limits;
GSTIN checksum; DB CHECK constraints and append-only audit design; protected data directory DACL; DPAPI device key;
first-instance pipe, remote clients rejected, identification-only impersonation; hash-chained logs with signed
checkpoints; trusted clock; conflict-safe registry writes; privacy exclusions by construction.

## 7. Tests actually executed
38 automated tests (unit, integration with PostgreSQL, end-to-end) with the race detector; `go vet` for Linux and Windows;
Windows cross-builds; licence-manager binary smoke test. See `docs/TEST-REPORT.md`.

## 8. Test results
38 passed, 0 failed. **No Windows test executed**; every Windows control is unverified.

## 9. Known limitations
`docs/KNOWN-LIMITATIONS.md` (18 items). Most important: no Windows validation; app control, Bluetooth, printers and
per-device USB approval not enforced yet (reported UNSUPPORTED); web control covers Chrome/Edge only.

## 10. Blockers
SmartEPT source access; Ametecs server facts; a Windows 11 test VM; code-signing certificate.

## 11. Pending dependencies
Payment gateway choice + sandbox keys; verified company contact details; commercial approval of expiry behaviour, GST config, trial/grace lengths.

## 12. Remaining development work
Desktop UI + 20-step wizard; device-install, app-control, Bluetooth/printer/network adapters; remaining 19 report types;
regulatory mapping from primary sources; Central Admin (RBAC/MFA), Customer Portal, payments/invoices; website;
MSI installer, signed updates; hardening, SBOM, AV testing, VAPT prep; Windows test execution; remaining documentation.

## 13. Production approval requirements
None requested yet. Before any deployment: infrastructure assessment, then approval for DNS (license.enforix.in),
server/vhost install, production key ceremony.

## 14. Recommended next action
Provide a Windows 11 test VM (or someone to run `docs/WINDOWS-BUILD-AND-TEST.md`) and SmartEPT read-only access;
meanwhile I continue with the desktop UI and wizard.
