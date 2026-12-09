# Cryptographic key management

| Key | Algorithm | Where the private key lives | Public part |
|---|---|---|---|
| Licence issuer | Ed25519 | Licence Manager host only, file 0600 owned by service user (HSM/KMS later) | embedded in desktop & consolidator (`issuer_keys.pem`) |
| Template signing *(planned)* | Ed25519 | offline signing workstation | embedded |
| Update manifest signing *(planned)* | Ed25519 | offline signing workstation | embedded |
| Authenticode code signing | per CA (EV/OV, HSM token) | CA-issued hardware token | certificate chain |
| Device identity | ECDSA P-256 | each PC, DPAPI-machine encrypted, SYSTEM/Admins ACL (TPM later) | in licence (fingerprint) and evidence |

All four Ametecs keys are separate; none is used for TLS or anything else.

## Generation (production, not yet performed)

On an offline machine: `enfx-keytool gen -purpose licence -out /secure/licence-2027a.key`. The tool refuses to write inside the repo. Record key ID, date, custodians. Two encrypted backups (e.g. `age`/GPG to two custodians) on separate offline media in separate locations; test restore by signing and verifying a test licence.

## Rotation

Desktop builds embed the **current and next** public keys. To rotate: ship a release embedding the new key as "next" ≥ 1 release cycle before switching the server to sign with it. Licences signed by the old key stay valid until they expire; remove the old public key only after every licence it signed has expired.

## Compromise

1. Stop the Licence Manager signing; switch to the "next" key.
2. Ship an emergency release removing the compromised public key (offline customers need an offline update package).
3. Re-issue licences to all active activations (online devices refresh automatically).
4. Record the incident; review CERT-In reporting obligations.

## Development key

Production keys were generated on the licence server on 2026-12-09 (private halves only in `/root/enforix-keys` there, never in Git): licence issuer `a1259dcde6d3a61e`, update signing `9a4352d89348ce33`. `cmd/*/issuer_keys.pem` holds the production licence key plus the **development** key `ce519fcd563f5146`, kept only so evaluation licences already handed out (valid to 12 Dec 2026) still work; remove the development key before the first production release. `cmd/enforix-service/update_keys.pem` holds only the production update key.
