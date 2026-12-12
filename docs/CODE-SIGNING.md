# Code-signing ENFORIX

Every ENFORIX program (`enforix-service.exe`, `enforix-desktop.exe`, `enforixctl.exe`,
`enforix-consolidator.exe`) and the MSI are Authenticode-signed with the Ametecs India code-signing
certificate: SHA-256 digests and an RFC 3161 timestamp, so signatures stay valid after the
certificate expires. Windows then shows **Verified publisher: Ametecs India Private Limited**, and
antivirus products treat the files as coming from a known publisher.

The certificate's private key never leaves its token (or cloud signing service). Nobody pastes it,
its PIN or a .pfx password into chat, Git or GitHub.

## One-time setup on the signing PC

1. Plug in the code-signing USB token and install its software if it is not there already
   (usually **SafeNet Authentication Client**; the same PC that signs SmartEPT is fine).
2. Check Windows sees the certificate: run `certmgr.msc` > Personal > Certificates. The Ametecs
   certificate with "Code Signing" under Intended Purposes must be listed. Note its **Thumbprint**
   (double-click > Details > Thumbprint) if more than one Ametecs certificate is listed.
3. Install signtool: Windows SDK installer, tick only **Windows SDK Signing Tools for Desktop Apps**
   (https://developer.microsoft.com/windows/downloads/windows-sdk/). Skip if SmartEPT is already
   signed with signtool on this PC.
4. Optional, saves typing the PIN twice per release: SafeNet Authentication Client > Advanced view >
   Client Settings > Advanced > **Enable single logon**.

A .pfx file works too: double-click it once to import it into Current User > Personal (mark the key
not exportable), then follow the same steps.

## Each release (two short signing runs)

The MSI has the programs inside it, so the programs are signed first, then the MSI built from them
is signed.

1. The release build puts the unsigned programs, plus `sign.ps1`, in
   `C:\laragon\www\ENFORIX\signing\<version>\programs\`.
2. On the signing PC, with the token plugged in, open PowerShell and run:

   ```powershell
   cd C:\laragon\www\ENFORIX\signing\<version>
   powershell -ExecutionPolicy Bypass -File .\sign.ps1 -Path .\programs
   ```

   Enter the token PIN when its window asks. It prints `OK` per file and writes `SIGNED.txt`.
3. The release build takes the signed programs, builds the MSI from them and puts it in
   `signing\<version>\installer\`. Run the same command with `-Path .\installer`.
4. The release build checks every signature again (`packaging/sign/check.sh`, also the programs
   inside the MSI) and refuses to make the client pack if anything is unsigned, changed after
   signing, signed by someone else, or not timestamped (`SIGNED=1 packaging/handover/build.sh ...`).

If more than one Ametecs certificate is on the PC, add `-Thumbprint <thumbprint>` (or set
`ENFX_SIGN_THUMBPRINT` once in Windows environment variables). Running the script again is safe: files
already signed by the same certificate are skipped.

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

`.github/workflows/windows.yml`, job `signing`: runs `sign.ps1` on real Windows with a throwaway
self-signed certificate, verifies with `signtool verify /pa`, and checks a second run signs nothing.
