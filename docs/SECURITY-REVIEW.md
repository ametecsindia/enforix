# Internal security review — 9 Dec 2026

Self-review of the code added on 9 Dec 2026 (admin account, updates, Central, Customer Portal, reports).
It is not an independent VAPT; the Blueprint acceptance list still requires one before production.

## Fixed during review
| Area | Finding | Fix |
|---|---|---|
| Portal sign-up | An unverified sign-up claimed the company e-mail domain, so anyone could block a real organisation from the free trial by registering `x@theirdomain` | Domain is claimed only after the mailbox is verified; first verified organisation wins (unique index) |
| Portal verification | 6-digit e-mail code had no attempt limit (brute force within 30 min) | Code voided after 5 wrong tries |
| Service setup | `net localgroup` resolved through PATH while running as SYSTEM | Full path `%SystemRoot%\System32\net.exe` |
| Reports | A focused report (e.g. hardware inventory, no controls) could be fed to the Consolidator and counted as a clean PC | Consolidator accepts only `endpoint-assessment` evidence |

## Checked, no change needed
- Portal/Central: every customer query filters by the session's customer ID; cross-tenant access to orders, invoices, PCs, tickets and codes returns 404 (tested).
- CSRF token on every signed-in POST; cookies HttpOnly, SameSite, Secure in production; CSP `default-src 'none'`.
- Payment webhook: HMAC-SHA256 with constant-time compare, amount check, idempotent replay, order claimed before fulfilment; disabled (503) when no secret is configured. Sandbox checkout only when `ENFX_PAYMENT_SANDBOX=1`.
- Paid subscriptions are created only through the Licence Manager API with `approved_by=payment:<id>`, so the audit log shows the payment.
- Secrets: SMTP password, webhook secret, licence and update private keys are read from files/env on the server only; none are in Git, the MSI or the desktop app.
- Admin password and recovery key: PBKDF2 hashes only; never in the certificate PDF, logs or e-mail.
- `math/rand` is used only for refresh jitter, never for secrets.

## Open items (need people, access or approval)
1. Independent VAPT before production.
2. Code-signing certificate (MSI and binaries are unsigned; SmartScreen warns).
3. Production licence and update keys generated offline (dev keys are in use).
4. Windows test matrix: nothing above is verified on Windows yet.
5. Login CSRF on the portal/central sign-in forms (low risk; add a pre-session token).
6. Portal sign-in has a per-account lockout but no per-IP rate limit; put it behind the reverse proxy's rate limiting.
