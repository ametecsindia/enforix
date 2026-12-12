# ENFORIX MSI installer

Build (Linux, `apt install wixl msitools`): `packaging/msi/build.sh 0.1.0 dist/windows-amd64`
→ `dist/ENFORIX-0.1.0-x64.msi`. `PREVIEW=1` builds a variant that does not start the
service; it exists only to capture installer screens under Wine and must never ship.

## Screens
Welcome (logo, taglines, company name, registered address, enforix.in, ametecsindia.com)
→ Licence agreement (EULA.txt) → ENFORIX administrator (optional) → progress → Finish
(open ENFORIX now; WebView2 warning if the runtime is missing). Repair/remove uses the
standard maintenance dialogs with the same artwork. Artwork: `make-assets.py` places the
official logo and shield unmodified (scaled only) on navy #102A43 / teal #24C7AD.

## What it installs
- `C:\Program Files\ENFORIX\` service, desktop app, enforixctl, consolidator, EULA.txt
- Windows service `ENFORIXService` (LocalSystem, automatic, restart on failure)
- Start-menu shortcut; Add/Remove Programs entry with icon, publisher, address, websites
- Custom action `enforix-service.exe -setup` (as SYSTEM): data folder ACL, event source,
  "ENFORIX Auditors" group, service recovery + permissions, first-start licence, admin account
- Uninstall runs `-teardown` first: emergency recovery removes ENFORIX policy values so an
  uninstall never leaves a PC locked down. `REMOVEDATA=1` also deletes ProgramData\ENFORIX.

## Silent deployment
```
msiexec /i ENFORIX-0.1.0-x64.msi /qn ACTIVATIONCODE=ENFX-XXXX-XXXX-XXXX
msiexec /i ENFORIX-0.1.0-x64.msi /qn LICENCEFILE=C:\deploy\enforix-licence.json ADMINUSER=itadmin ADMINEMAIL=it@company.in ADMINPASSWORD=...
```
A portal download places `enforix-trial.json` or `enforix-licence.json` next to the MSI;
it is used automatically. `ADMINPASSWORD` is listed in MsiHiddenProperties (masked in logs)
and hashed immediately; avoid passwords containing a double quote.

## Known limitations
- Code-signing: see CODE-SIGNING.md (programs, then the MSI, signed by the release-sign workflow with SSL.com eSigner).
- WebView2 is not installed by the MSI; the Finish screen says when it is missing. Windows 11
  includes it; the prototype `install.ps1` can bootstrap it on Windows 10.
- A local Windows administrator can always remove software (for example `msiexec /x`);
  the ENFORIX administrator login protects ENFORIX settings, not Windows itself.
- Screens were checked under Wine on Linux; fonts and the password masking differ from
  Windows (Wine does not mask password fields). Test on Windows 10 22H2 and 11 before release.

## Signed updates
1. Build the new MSI (version must be higher than installed ones).
2. On the offline signing machine: `enfx-keytool manifest -key update.key -msi ENFORIX-0.2.0-x64.msi -version 0.2.0 -url https://updates.enforix.in/v1/stable/ENFORIX-0.2.0-x64.msi -notes "..." -out manifest.json`
3. Publish `manifest.json` at `https://updates.enforix.in/v1/stable/manifest.json` and the MSI at the URL inside it.
4. Offline sites: copy the manifest (renamed `enforix-update.json`) and the MSI into one folder; the ENFORIX administrator installs it from Software Updates.

PCs verify the manifest with the embedded update public key (`cmd/enforix-service/update_keys.pem`,
currently a DEVELOPMENT key: replace with the production key before release), copy the MSI into
ProgramData\ENFORIX\updates, check SHA-256 and size, refuse downgrades, then start msiexec detached.
Once a code-signing certificate exists, the Authenticode signature should be checked as well.
