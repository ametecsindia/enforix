# Code-signing ENFORIX

Every ENFORIX program (`enforix-service.exe`, `enforix-desktop.exe`, `enforixctl.exe`,
`enforix-consolidator.exe`) and the MSI are Authenticode-signed with the Ametecs India code-signing
certificate: SHA-256 digests and an RFC 3161 timestamp, so signatures stay valid after the
certificate expires. Windows then shows **Verified publisher: Ametecs India Private Limited**, and
antivirus products treat the files as coming from a known publisher.

The private key never leaves SSL.com's cloud HSM. The eSigner login and secret code live only in
GitHub environment secrets that Ametecs adds; nobody pastes them into chat or Git.

## How: SSL.com eSigner (cloud), signed by GitHub Actions

Ametecs has an SSL.com OV code-signing certificate enrolled in **eSigner**
(O=AMETECS INDIA PRIVATE LIMITED, Hyderabad, Telangana). The key is in SSL.com's cloud HSM, so no
token or PC is needed: the `release-sign` workflow (`.github/workflows/release-sign.yml`) builds the
programs, signs them with jsign, builds the MSI from the signed programs, signs the MSI, and checks
every signature (`packaging/sign/check.sh`). Each run costs 5 eSigner signings.

### One-time setup (Ametecs, in the browser; never paste these values in chat)

1. secure.ssl.com > Dashboard > *esigner enrolled orders* > the Code Signing order: note the
   **Credential ID**; set or enter the eSigner PIN and copy the **secret code** shown with the QR code
   (the base64 text, not the PIN).
2. Make sure an **eSigner signing subscription** is active (OV Tier 1: 20 signings a month, or 240 a
   year; https://www.ssl.com/guide/esigner-pricing-for-code-signing/).
3. GitHub > ametecsindia/enforix > Settings > Environments > **release** (create it if missing):
   - Deployment protection rules: Required reviewers = ametecsindia.
   - Environment secrets: `ESIGNER_USERNAME`, `ESIGNER_PASSWORD` (SSL.com login),
     `ESIGNER_CREDENTIAL_ID`, `ESIGNER_TOTP_SECRET` (the secret code from step 1).

### Each release

Push a tag `sign/<version>/<commit>` (e.g. `sign/0.1.15/c328e96`) on the branch that has the workflow,
or (once the workflow is on the default branch) GitHub > Actions > **release-sign** > Run workflow: version = e.g.
`0.1.15`, untick *sandbox*. Approve the run when GitHub asks. The artifact
`ENFORIX-<version>-signed` holds the signed MSI and consolidator; the client pack is then made with
`SIGNED=1 packaging/handover/build.sh <version> <msi> <consolidator> <out>`, which refuses unsigned
files. With *sandbox* ticked, the same steps run against SSL.com's public demo account (no secrets,
no signings used, signature not trusted by Windows), to test the workflow.

### Alternative: signing on a Windows PC

`packaging/sign/sign.ps1` signs with any certificate Windows can see: a USB token, an imported .pfx,
or eSigner through SSL.com's **eSigner CKA** (Cloud Key Adapter), which makes the eSigner certificate
appear in the Windows store. Run it on the programs folder, build the MSI from the signed programs,
then run it on the MSI:

```powershell
powershell -ExecutionPolicy Bypass -File .\sign.ps1 -Path .\programs
```

It needs signtool (Windows SDK, "Signing Tools for Desktop Apps"); add `-Thumbprint` if more than
one Ametecs certificate is installed. Files already signed by the same certificate are skipped.

## Checking a signed file

Right-click the MSI or exe > Properties > **Digital Signatures**: "Ametecs India Private Limited",
with a timestamp. Or: `signtool verify /pa /all /v <file>`.

## SmartScreen

- An **EV** certificate gets SmartScreen trust immediately.
- An **OV** certificate removes "Unknown publisher" at once, but the blue "Windows protected your PC"
  screen can still appear for the first few weeks, until enough PCs have installed files signed by
  that certificate. Reputation is tied to the certificate, so SmartEPT's downloads also help ENFORIX.
  Keep signing every release with the same certificate; when it is renewed, reputation carries over
  only if the CA keeps the same subject name.
- Bank antivirus or EDR may still need the publisher allow-listed once: give them the certificate's
  name and thumbprint from `SIGNED.txt`.

## Tests

`release-sign` runs in sandbox mode on every change to it (SSL.com demo account).
`.github/workflows/windows.yml`, job `signing`: runs `sign.ps1` on real Windows with a throwaway
self-signed certificate, verifies with `signtool verify /pa`, and checks a second run signs nothing.
