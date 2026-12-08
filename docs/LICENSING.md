# Licensing business logic

## Entities

- **Customer** (organisation; GSTIN validated with checksum; state code for place of supply).
- **Subscription** — a pool of N seats for a term. One activation code per subscription (random 160-bit, shown once, stored as SHA-256). Additional purchases = additional subscriptions (optionally co-terminated).
- **Activation** — one seat held by one device key fingerprint.

## Lifecycle (master instruction §8)

| Brief's state | How ENFORIX represents it |
|---|---|
| Created, Payment pending, Paid | stored subscription states `created → payment_pending → paid` |
| Available | derived: paid, in term, seats − active activations |
| Activated / Active | activation `active` (activated = row created; active = valid licence on device) |
| Expiring soon | derived: ≤ 30 days to term end |
| Grace period | derived: after term end, ≤ grace days (default 15, per subscription) |
| Expired | derived: after grace |
| Released | activation `released` (device receipt or portal) — seat returns to pool |
| Transferred | activation `transferred` (replacement PC approved by Ametecs) — seat returns |
| Revoked | subscription `revoked` or activation `revoked` |

Invalid transitions are rejected in code (`pkg/licence/states.go`) and every change is written to `audit_log`.

## Seat allocation

**Online:** the device signs an activation request with its own key. The server locks the subscription row (`FOR UPDATE`), checks paid + in term, returns the existing activation if this device already holds one (safe retry), otherwise counts active activations and inserts only if below `seats`. Frontend checks are not relied on.

**Offline:** the device writes the same signed request to a file; an administrator uploads it to the portal; the server runs the identical transaction (without the ±15-minute clock window) and returns a licence file whose `refresh_after` equals the term end. Offline seats count exactly like online seats.

**Offline revocation is not immediate.** A revoked or released offline device keeps a valid signed licence until its term end. The seat is freed centrally only when (a) the device produces a signed release receipt (`enforixctl licence release`), or (b) Ametecs approves a transfer for a lost/dead machine, accepting that the old machine may keep running until term end.

## Licence document

Ed25519-signed by the Ametecs licence key; contains customer, subscription, device fingerprint, validity, grace days, refresh-after (7 days + random 0–3 days for online, so refreshes spread out), echoed nonce. The desktop holds only public keys (current + next for rotation).

## Renewal

Central extends `term_end` (from the later of the current end and today; or to an explicit co-termination date). Online devices pick it up at their next refresh; offline devices upload a signed renewal request and import the new file. No reinstall.

## Expiry behaviour — recommendation (needs Ametecs commercial approval)

| Function | Active / expiring / grace | Expired |
|---|---|---|
| Enforcement of last verified policy | yes | **yes** (never unprotect) |
| Exceptions, rollback, emergency recovery, uninstall | yes | **yes** |
| Historical logs and reports, signed evidence export | yes | yes, report states licence expired |
| New/changed restrictive policies, policy import | yes | no |
| Software & template updates | yes | no (security hotfixes: Ametecs decision) |

Reminders at 30/15/7/3/1/0 days (computed client-side; email/portal notifications are part of the portal milestone).

## Pricing

Not in the desktop. GST computed in paise with intra-state CGST+SGST / inter-state IGST (`server/licensing/gst.go`). Rate (default 18%), HSN/SAC, supplier state and all prices are Central configuration to be confirmed by Ametecs accounts. Orders will store an immutable price snapshot (`subscriptions.price_snapshot`).


## Identity used for licensing, and the portal trial (added 2026-12-08)

| Identifier | What it is | Sent to Ametecs | Used for |
|---|---|---|---|
| Device key (endpoint ID) | ECDSA P-256 key pair generated on the PC at first start; private half DPAPI-protected (machine scope) in `C:\ProgramData\ENFORIX`, never leaves the PC. Endpoint ID = SHA-256 of the public key. | public key only | Binds every licence to one PC; signs activation, refresh, release, reports and policy packages. A copied licence file does not verify on another PC. |
| Hardware ID | SHA-256 of `"ENFORIX-HWID-v1|"` + SMBIOS system UUID (from firmware, survives Windows reinstall); falls back to the Windows MachineGuid when firmware reports a placeholder UUID. | salted hash only, never the raw UUID | Trial anti-reset only: one trial per physical PC, across reinstalls and customer accounts. |
| PC name, ENFORIX version, Windows version | as shown in Windows | yes | Shown to the customer in the portal device list. |

No MAC address, disk serial, user name, IP-based fingerprint, or any personal data is used.

Portal trial: every portal download carries a fresh code for the customer's single trial subscription (`enforix-trial.json` next to the installer). The service activates it on first start, without an administrator. Each PC's licence ends `trial.days` (default **3**, set in Central) after that PC's first trial activation; grace is 0. The organisation is capped at `trial.seats` PCs (default 10). One customer account per GSTIN (unique index). After the trial, normal expiry rules apply: the last approved policy stays enforced, nothing is unlocked or locked, and the customer can activate a paid code at any time.

Known limits: a PC whose firmware has no real UUID falls back to MachineGuid, which a Windows reinstall changes; email-domain duplicate checks belong to the customer portal (not built yet); device keys are software keys until the TPM key provider lands (planned).
