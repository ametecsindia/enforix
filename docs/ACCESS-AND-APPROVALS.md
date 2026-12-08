# Access needed and approvals pending

## Access needed (blocking or limiting work)

| Need | Why | What exactly |
|---|---|---|
| SmartEPT Agent source, read-only | Phase 1 reuse assessment (§3) | Repo URL; read-only GitHub access for this workspace (GitHub user `ametecsindia` connected at claude.ai/connect-github and the Claude GitHub App installed on that repo); current branch and commit to assess |
| Ametecs server details, read-only | Infrastructure assessment (§7) | OS/version, CPU/RAM/disk, current workloads, web server (nginx/Apache) and vhosts, DB engine/version, TLS method (certbot?), backup method, firewall tool, who manages DNS for enforix.in. Command outputs are enough; no credentials needed |
| Windows 11 test VM | Validate enforcement (§43) | VM reachable by a remote session, or someone to run the test matrix |
| Code-signing certificate | Signed installer (§42) | OV/EV Authenticode cert on hardware token for Ametecs India Pvt Ltd (procurement takes days–weeks) |
| Payment gateway sandbox | Portal purchases (§36) | Which gateway Ametecs already uses (Razorpay/PayU/Cashfree/CCAvenue…) and sandbox keys |
| Verified company contact details | Website (§37) | Registered address, CIN, GSTIN, support email/phone |

## Approvals required before (none requested yet)

Modifying SmartEPT; any production server change; DNS for enforix.in; public deployment; firewall ports; paid cloud resources; live payment credentials; production signing keys; installing restrictive policies on live customer PCs; publishing a release.

## Commercial decisions requested

1. Expiry behaviour table in `LICENSING.md`.
2. GST rate/HSN-SAC/supplier state with accounts.
3. Trial length (proposed 15 days), grace period (proposed 15 days).
