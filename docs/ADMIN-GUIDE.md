# ENFORIX administrator guide (customer IT)

For the person who installs and runs ENFORIX on the organisation's PCs. Evaluation build 0.1.0:
nothing in this guide has been validated on Windows yet (see KNOWN-LIMITATIONS.md).

## 1. Requirements
- Windows 11, Windows 10 22H2 or Windows 10 LTSC 2021; 64-bit; Pro, Enterprise or Education.
- A Windows administrator account to install.
- Microsoft Edge WebView2 Runtime for the ENFORIX window (built into Windows 11; run `webview2.ps1` from the package on Windows 10 if the window does not open). Protection works without it.

## 2. Install
1. Keep the licence file from the Customer Portal (`enforix-trial.json`, `enforix-activation.json` or `enforix-licence.json`) in the same folder as the MSI.
2. Run `ENFORIX-<version>-x64.msi`, accept the licence agreement and create the **ENFORIX administrator** (user name, recovery e-mail, password of 10+ characters that does not contain the user name).
3. Silent install for many PCs: `msiexec /i ENFORIX-<version>-x64.msi /qn`. The administrator is then created in the app at first start.

What gets installed: `C:\Program Files\ENFORIX` (service, app, `enforixctl`, Consolidator), data in `C:\ProgramData\ENFORIX` (Administrators and SYSTEM only), the Windows service **ENFORIX Security Service**, the local group **ENFORIX Auditors**.

## 3. Roles
| Who | Can |
|---|---|
| ENFORIX administrator (own login) | change policies, exceptions, licence, settings, updates, recovery, authorise uninstall |
| Members of the Windows group "ENFORIX Auditors" | view everything, generate reports |
| Everyone else, including other Windows administrators | view status only |

Sign in from the sidebar; the session ends after 15 minutes without activity. Five wrong passwords lock sign-in for 1 minute, doubling up to 1 hour.

## 4. First setup (wizard)
- **Recovery key**: shown once after the administrator is created. Print it or save it off the PC. It resets the password without internet and authorises uninstall.
- **Organisation and PC details**: type the organisation name identically on every PC. Upload the company logo (PNG/JPG up to 512 KB); reports show it with the company name at the top and "Powered by ENFORIX" at the bottom.
- **Policy**: choose a template, keep **Audit** mode first (records, never blocks), tick the business websites and devices, preview, then **Back up, apply and verify**. Switch to **Enforce** only after reviewing what Audit recorded.
- **Installation Certificate**: saved to the administrator's `Documents\ENFORIX` folder and `C:\ProgramData\ENFORIX\certificates`. It never contains the password or recovery key.

## 5. Day to day
- **Exceptions**: Approved / Temporary Exceptions pages; temporary ones expire automatically (15 minutes to 24 hours or a custom date).
- **Rollback**: Security Policies → Roll back to previous version.
- **Reports**: Audit Reports → choose one of 14 types → Generate. PDF + CSV + signed `.enfxevidence` in `Documents\ENFORIX`. CLI: `enforixctl report -type device-control -out C:\Audit`.
- **Several PCs**: collect each PC's *Endpoint Security Assessment* `.enfxevidence` in one folder and run `enforix-consolidator.exe -in C:\Audit` (optional `-logo logo.png -org "Name"`).
- **Updates**: Software Updates → Check for updates (online), or Install from folder (offline; the folder holds the MSI and `enforix-update.json`). Only packages signed by Ametecs and newer than the installed version are accepted.

## 6. Licences
- **Online activation**: Licence Management → Activate online with the activation code.
- **Offline activation**: Licence Management → Create offline activation request → upload the file in the Customer Portal (Offline activation) → copy `enforix-licence.json` back → **Import**.
- **Offline renewal**: Create offline renewal request → Central/Portal → Import the new file.
- **Move to another PC**: Release licence. Offline PCs produce a signed release receipt to upload.
- **Expiry**: protection stays as configured; nothing is unblocked or locked. Reports, recovery, exceptions and uninstall keep working.

## 7. Recovery
- **Forgot the ENFORIX password**: sign-in → Forgot password → recovery key (offline), or a one-time e-mail code to the recovery address (needs internet and Ametecs' e-mail service switched on). Using the recovery key replaces it with a new one: print the new key.
- **Something important is blocked**: Settings → Emergency recovery (or `enforixctl recovery enter -reason "..."`). Removes only ENFORIX's own settings at once; `recovery exit` restores enforcement.
- **Window will not open**: `"C:\Program Files\ENFORIX\enforixctl.exe" status`, `report`, `recovery` all work from an administrator PowerShell (they ask for the ENFORIX administrator login).

## 8. Uninstall
Only the ENFORIX administrator can uninstall:
1. Settings → **Uninstall ENFORIX…** (or `enforixctl uninstall-authorize`): allowed for 15 minutes, single use.
2. Windows Settings → Apps → ENFORIX → Uninstall.

Without the app: `msiexec /x ENFORIX-<version>-x64.msi UNINSTALLKEY=<recovery key>`. If no ENFORIX administrator was ever created, any Windows administrator can uninstall.
Uninstall first leaves enforcement (so the PC is never left locked), then removes the program. Data in `C:\ProgramData\ENFORIX` stays unless `REMOVEDATA=1` is passed.
A Windows administrator with full control can still stop or delete ENFORIX by hand; give staff standard accounts.

## Logs for checking and troubleshooting

- **Security Events** and **Audit Logs** (Evidence): search by words the entry contains, choose From and To (date and time), then **Search**. **Export CSV** saves what the search shows; **Export to PDF** saves the signed report. **Verify log integrity** checks the hash chain.
- **Help & Support → Application log** (auditors and the ENFORIX administrator): what the ENFORIX service on this PC did: start and stop, every change and who made it (OK / ERROR lines), security events (EVENT lines), licence and update checks, warnings and slow actions. Choose 100–1000 lines, Everything / Warnings and errors / Errors only, and text to search, then **Load log**, then **Copy for developer** and paste it into the support ticket. The file is `C:\ProgramData\ENFORIX\logs\enforix.log` (2 MB, one older copy kept); from the command line: `enforixctl logs -lines 200 -level WARN -find policy`. It never contains browsing, documents or employee activity and is never sent anywhere by ENFORIX.
