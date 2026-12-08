# Threat model (STRIDE, Milestone 1 scope)

Assets: customer security policy, enforcement state, audit evidence, licence entitlements, Ametecs signing keys, customer commercial data.

| # | Threat | Actor | Mitigation (implemented unless marked) | Residual risk |
|---|---|---|---|---|
| T1 | Employee changes policy / adds exception | standard user | Service-side role check from Windows token; pipe rejects remote clients; data dir ACL SYSTEM/Admins | none known for standard users |
| T2 | Employee deletes ENFORIX registry values | standard user | HKLM\Policies writable only by admins; reconcile re-applies within 15 min and logs | — |
| T3 | Local administrator disables ENFORIX | local admin | Audit events, signed checkpoints, report shows recovery/clock/log failures | **Cannot be prevented by software**; use standard accounts |
| T4 | Forged licence | anyone | Ed25519 signature, device-fingerprint binding, type-prefixed signatures | issuer key compromise → see KEY-MANAGEMENT |
| T5 | Licence copied to another PC | customer | Bound to device key fingerprint; key DPAPI-machine protected | admin could copy key+DPAPI context via full disk clone; TPM key planned |
| T6 | Clock rollback to extend exceptions/licence | user/admin | Trusted high-water clock; rollback flagged in reports | first-boot clock wrong before any observation |
| T7 | Replay of refresh/activation | network attacker | TLS; monotonic request timestamps; nonce echo; ±15 min window online | — |
| T8 | Excess activations by racing requests | customer | Row lock + unique partial index; concurrency test | — |
| T9 | Tampered/forged evidence in audit | agency staff | Device-signed evidence + Ametecs licence binding; consolidator marks INVALID/UNLICENSED | a compromised PC can sign false evidence about itself |
| T10 | Policy package from another organisation / tampered | attacker | Signature + same-customer licence check + preview | — |
| T11 | Log edit/deletion | admin | SHA-256 chain, signed hourly checkpoints, report flags broken chain | whole-DB deletion detectable only by missing evidence |
| T12 | Malicious update | supply chain | *(planned)* signed manifests, hash verify, downgrade protection, Authenticode | not yet implemented |
| T13 | Licence API abuse / brute force codes | internet | 160-bit codes, rate limits, body size limits, admin token constant-time compare | in-process rate limiter only |
| T14 | Central admin account takeover | attacker | *(planned)* MFA, RBAC; interim single bearer token | **interim token is a single shared secret — do not expose admin API publicly** |
| T15 | Tenant data leakage in portal | customer | *(planned)* tenant-scoped queries + tests | portal not built |
| T16 | Privacy: ENFORIX becomes surveillance | — | No screenshot/keylog/browsing/clipboard code exists; only minimal domain/device metadata in events; no log upload | — |
| T17 | Named-pipe squatting by malware | local process | FILE_FLAG_FIRST_PIPE_INSTANCE; clients use SECURITY_IDENTIFICATION | malware running before service start as admin |
| T18 | ENFORIX breaks business ops (bank portal, Meet) | — | No shared-CDN blocking; audit mode first; preview; exceptions; recovery | category lists need maintenance |
