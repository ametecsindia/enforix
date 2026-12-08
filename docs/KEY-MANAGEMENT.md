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

`cmd/*/issuer_keys.pem` currently contains a **development** key (ID `ce519fcd563f5146`) generated 2026-12-08 in the build container. Its private half is not in the repository and is not to be used beyond development. Release builds must replace this file.
