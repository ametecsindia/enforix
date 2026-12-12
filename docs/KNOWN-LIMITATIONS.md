# Known limitations register

| ID | Limitation | Impact | Plan |
|---|---|---|---|
| L-01 | No Windows validation of any control yet | All Windows controls report at best NOT VERIFIED until tested | Windows test VM (WINDOWS-BUILD-AND-TEST.md) |
| L-02 | Device & web controls are machine-wide | Per-user rules/exceptions are reported UNSUPPORTED for them | evaluate per-user HKCU policies |
| L-03 | USB/SD/MTP: no per-device approval yet | Approving one pen drive does not exempt it; warning shown | Device Installation Restrictions adapter |
| L-04 | SD cards share the USB "Removable Disks" class | cannot differ from USB storage | inherent to mechanism |
| L-05 | Web control covers Chrome, Edge, Brave and Firefox (0.1.15) | Opera, Vivaldi, Tor Browser and portable browsers ignore the policies; detected (WEB-BYPASS-001); Web page button blocks Opera and Vivaldi as programs | block other browsers as programs |
| L-06 | Media control = blocking whole streaming services by domain | No per-capability (mic/camera/screen-share per site) control yet; YouTube embeds on other sites not blocked | Chrome/Edge per-origin policies |
| L-07 | Application control is deny-list only (App Control for Business); renamed files bypass file-name rules | prefer product/hash rules | Windows validation |
| L-08 | Bluetooth file transfer, browser screen sharing, virtual printers, VPN/proxy apps not enforced | UNSUPPORTED in reports | adapters |
| L-09 | Screen capture & clipboard restriction not offered | — | only if a reliable mechanism is validated |
| L-10 | Since 0.1.15 Windows administrators cannot stop, disable or delete the service with Services/sc/PowerShell (service permissions), an ended process restarts in 5 s, a SYSTEM watchdog task re-enables it, and every gap or change is a Security Event. An administrator who takes ownership of the service or boots another OS can still get round it | tamper resistant, not tamper proof | standard user accounts (Windows LAPS); a Microsoft-signed protected (PPL/ELAM) service needs Microsoft Virus Initiative membership |
| L-11 | Device key not TPM-backed | key could be extracted by an admin with offline disk access | CNG/TPM P-256 key |
| L-12 | USB functional probe may not reflect user experience if RSA policy doesn't apply to LocalSystem | could under/over-state | verify W-06 |
| L-13 | Blocked website visits (0.1.15) are read from browser window titles by a hidden helper in each signed-in session (Chromium locks its session files on Windows): Chrome/Edge/Brave within ~1 s with the site name; Firefox within ~5 s but its Blocked Page does not show which site; a blocked page closed within ~1 s may be missed; private windows are turned off while websites are blocked | most but not every blocked attempt is recorded; Firefox records lack the site | browser extension (needs Chrome Web Store / Edge Add-ons listing) |
| L-14 | Offline licences cannot be revoked before expiry | by design | documented |
| L-15 | The licence admin API (`/api/v1/admin/*`) uses a bearer token; Central and Portal call it in-process | the reverse proxy must block `/api/v1/admin/*` publicly | SERVER-DEPLOYMENT.md |
| L-16 | Website category lists are curated static lists | new sites not covered | template updates |
| L-17 | Windows lifecycle table is static | must be updated with releases | template/regulatory updates |
| L-18 | Payments sandbox only; no credit notes; supplier GSTIN not configured | no real sales through the portal yet | gateway onboarding (approval) |
| L-19 | MSI and binaries unsigned | SmartScreen warns | code-signing certificate |
| L-20 | Dev licence and update keys in use | not for production | offline key ceremony |
| L-21 | E-mail password reset waits for the SMTP app password | recovery key works offline | Ametecs to supply credentials |
| L-22 | Control mapping uses themes, not bank clause numbers | auditors map themes to their checklist | import bank checklists when supplied |
| L-23 | MSI does not install WebView2 | ENFORIX window may not open on some Windows 10 PCs | `webview2.ps1` in the package |
| L-24 | Website not published; EULA and site wording need legal review | — | approval + legal review |

## Windows version and edition support (added 2026-12-08)

| Target | Status |
|---|---|
| Windows 11 23H2/24H2/25H2, LTSC 2024 (x64) | Primary target. Not yet validated on Windows (see WINDOWS-BUILD-AND-TEST.md). |
| Windows 10 22H2 (19045), Windows 10 Enterprise LTSC 2021 (19044) | Supported target. Same registry mechanisms; posture marks 22H2 REVIEW (patched only under ESU: consumer to 2027-10-12, commercial up to 2028-10-10). Needs its own Windows test pass. |
| Older Windows 10, 32-bit, ARM64 | Not supported (installer refuses). |
| Home editions | Not supported for device control: Device Installation / Removable Storage policies are documented for Pro, Enterprise and Education. Posture check SYS-OS-002 reports REVIEW. |
| WebView2 Runtime | Built into Windows 11; `webview2.ps1` in the client package installs it on Windows 10 if missing (Microsoft-signed bootstrapper, signature checked). |
| App Control for Business | Used for application control; availability per edition to be confirmed on Windows. |
