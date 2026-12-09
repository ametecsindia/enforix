# ENFORIX System Architecture (Milestone 1)

Describes what is implemented. Planned parts are marked *(planned)*.

## Components

```
 Customer PC (no server needed)                       Ametecs-hosted
 ┌──────────────────────────────────────────┐        ┌─────────────────────────────┐
 │ enforixctl / Desktop UI (planned)        │        │ Licence Manager (Go, PG16)  │
 │   │ named pipe \\.\pipe\ENFORIX.Service  │ HTTPS  │  licence.enforix.in         │
 │   ▼ (caller identified from Windows token)│◄──────►│  activation/refresh/release │
 │ ENFORIX Service (LocalSystem)            │ rare,  │ Central Admin (planned)     │
 │  agent ─ engine ─ adapters ─ HKLM policy │ jittered│ Customer Portal (planned)   │
 │    │       │                             │        │ Update service (planned)    │
 │    │       └ store (SQLite, hash-chain)  │        └─────────────────────────────┘
 │    ├ posture (read-only PowerShell/CIM)  │
 │    ├ report (PDF/CSV/signed evidence)    │──► .enfxevidence ──► Audit Consolidator (any PC)
 │    └ devkey (ECDSA P-256, DPAPI)         │──► .enfxpolicy   ──► other PCs of same customer
 └──────────────────────────────────────────┘
```

| Package | Responsibility |
|---|---|
| `pkg/sign` | Typed signed envelopes (Ed25519 issuer keys, ECDSA P-256 device keys) |
| `pkg/policy` | Catalogue, rule/exception model, precedence, validation, compilation, templates |
| `pkg/engine` | Safe apply pipeline, registry adapters, verification, reconcile, rollback, recovery |
| `pkg/winreg` | HKLM abstraction (real on Windows, in-memory for tests) |
| `pkg/store` | Endpoint SQLite: settings, policy versions, hash-chained logs, checkpoints, trusted clock |
| `pkg/posture` | Read-only Windows assessment; OS-independent classification |
| `pkg/evidence`, `pkg/report` | Control results, signed reports, branded PDF/CSV |
| `pkg/consolidator` | Multi-PC evidence consolidation |
| `pkg/licence` | Licence format, verification, states, feature gates, device requests |
| `pkg/ipc`, `pkg/agent` | Authenticated local IPC and the service command set |
| `server/licensing` | Licence Manager HTTP API and PostgreSQL schema |

## Architecture decision records

**ADR-001 Go for all components.** Cross-compiles real Windows executables (no runtime to install, no cgo), so every change is compiled for Windows and unit-tested in CI even without a Windows builder. One language shares the licence/signing code between client and server. Trade-off: Windows UI needs WebView2 rather than WPF. *User approved 2026-12-08.*

**ADR-002 Enforce through documented Windows policy mechanisms, not hooks or drivers.** Removable storage uses the "Removable Storage Access" Group Policy registry values; web control uses Chrome/Edge enterprise policies. These are what an IT administrator would set with Group Policy, are supported by Microsoft/Google, survive reboots and service crashes (enforced by Windows/browser, not by our process), and do not trigger AV heuristics the way hooking does. Limitation: machine-wide, not per user.

**ADR-003 Signed envelopes over exact bytes, with a type prefix.** Avoids JSON canonicalisation bugs; a licence signature can never validate as a policy or update manifest.

**ADR-004 Device identity = ECDSA P-256.** TPMs (Microsoft Platform Crypto Provider) support P-256 but not Ed25519, so moving the key into the TPM later keeps the format. Today the key is DPAPI-machine-protected in an ACL-restricted folder.

**ADR-005 Seat allocation by row lock.** `SELECT … FOR UPDATE` on the subscription serialises activations per subscription; a partial unique index prevents one device holding two seats. Tested with 40 concurrent requests for 10 seats.

**ADR-006 Policy sharing trust via licences.** A `.enfxpolicy` is signed by the exporting PC's device key and carries that PC's Ametecs-signed licence. Importers accept it only if the licence is genuine and has the same customer ID as their own. No customer key management or server needed.

**ADR-007 Never overwrite someone else's policy.** The engine records exactly which registry values it wrote. Any value it did not write (domain GPO, Intune, another product) is reported as a conflict and left untouched; recovery removes only ENFORIX's own values.

**ADR-008 Roles come from the Windows token, checked in the service.** Admin = elevated member of Administrators (UAC consent is the re-authentication); Auditor = member of local group "ENFORIX Auditors"; everyone else = employee (status only). No ENFORIX passwords, so no master password and recovery stays with the customer's own Windows administrators.

**ADR-009 Derived, not stored, time states.** "Expiring soon", "grace", "expired" and "available seats" are computed from dates/counts so they can't drift.

**ADR-010 No HTTPS interception, no root certificates, no kernel driver** in the initial product (master instruction §16, §26).

**ADR-011 Expiry never unprotects.** Licence expiry gates updates, template/policy import and new policy authoring only; enforcement, exceptions, rollback, recovery, reports and uninstall always work. *Needs commercial approval* (see `LICENSING.md`).

## Data flows leaving the PC

Only to the Licence Manager: device public key, device fingerprint, computer name, ENFORIX and Windows version, activation code, nonces/timestamps. No security events, browsing data, inventory or reports leave the PC unless an administrator exports a file.
