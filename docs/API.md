# Licence Manager API (v1)

Base: `https://license.enforix.in`. JSON bodies ≤ 64 KB. Errors: `{"error": code, "message": text}`.
Device endpoints are rate limited per IP (30/min) and take a **signed envelope** (`pkg/sign.Envelope`)
whose payload is the request and whose embedded public key is the device key; the server derives
the device identity from that key.

| Method & path | Auth | Body (payload) | Success | Errors |
|---|---|---|---|---|
| `POST /api/v1/activations` | device signature | `ActivationRequest{activation_code, device_name, app_version, os_version, nonce, created_at}` (±15 min) | `{licence: Envelope}` | 400 bad_signature/clock, 402 not_paid, 403 expired, 404 invalid_code, 409 no_seats |
| `POST /api/v1/licences/verify` | device signature | `RefreshRequest{licence_id, app_version, nonce, created_at}` (monotonic) | `{licence}` | 404, 409 replay, 410 not_active/revoked |
| `POST /api/v1/licences/release` | device signature | `ReleaseReceipt{licence_id, released_at, nonce}` | `{status: released}` | 404, 409 |
| `POST /api/v1/licences/offline-request` | portal/admin | activation envelope (no clock window) | `{licence}` | as activation |
| `POST /api/v1/licences/offline-renewal` | portal/admin | refresh envelope | `{licence}` | as verify |
| `POST /api/v1/licences/offline-release` | portal/admin | release receipt | `{status}` | |
| `POST /api/v1/admin/customers` | admin | `{name, gstin?, state_code?, email?, phone? (+91…)}` | `{id}` | 400 bad_gstin/invalid |
| `POST /api/v1/admin/subscriptions` | admin | `{customer_id, seats, state, years | trial+trial_days, grace_days?, complimentary?, approved_by?, price_snapshot?}` | `{id, activation_code}` (code shown once) | 400 approval_required |
| `POST /api/v1/admin/subscriptions/{id}/state` | admin | `{state, reason}` | `{state}` | 409 invalid_transition |
| `POST /api/v1/admin/subscriptions/{id}/renew` | admin | `{years 1-5 | co_terminate, reference}` | `{term_end}` | 409 not_paid |
| `POST /api/v1/admin/activations/{id}/revoke` | admin | `{reason, transfer?}` | `{state, note}` | 409 |
| `GET /api/v1/admin/customers/{id}/summary` | admin | — | purchased/active/available/released/transferred/revoked, per subscription | |
| `POST /api/v1/admin/customers/{id}/trial` | admin (portal) | — | `{subscription_id, activation_code, days, seats}`: creates the customer's single trial subscription on first call, fresh code per download | 403 customer_inactive |
| `PUT /api/v1/admin/settings/trial` | admin | `{days 1-30, seats 1-1000}` (default 3 days, 10 PCs per organisation) | settings | 400 |
| `GET /healthz` | none | — | `ok` | |

Admin auth is an interim bearer token (`ENFX_ADMIN_TOKEN_FILE`); it will be replaced by Central Admin sessions with MFA and per-user RBAC. Planned (blueprint step 33): `GET /api/v1/releases/latest`, `GET /api/v1/policy-templates[/{id}]`, `POST /api/v1/payments/webhook`.
