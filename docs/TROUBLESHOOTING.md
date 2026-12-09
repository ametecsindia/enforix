# ENFORIX troubleshooting (Windows)

First step for any problem: open ENFORIX > **Help & Support > Save diagnostics** (or, if the app will not open,
run `"C:\Program Files\ENFORIX\enforixctl.exe" diagnostics -out %USERPROFILE%\Documents` in a Command Prompt).
It writes `ENFORIX-diagnostics-<date>.zip` to Documents (the Help page in the app saves it to Documents\ENFORIX). It holds service and Windows status only: user names
and the PC name are removed, and there are no employee details, documents or browsing data. Send that zip with
the bug report.

| Symptom | Likely cause | What to do |
|---|---|---|
| Uninstall from Settings > Apps fails with error **1722** or "There is a problem with this Windows Installer package" | Uninstall was not authorised (this is the uninstall protection working) | In ENFORIX, sign in as the ENFORIX administrator > Settings > **Uninstall ENFORIX…**, then uninstall within 15 minutes. Or: `msiexec /x ENFORIX-0.1.0-x64.msi UNINSTALLKEY=<recovery key>`. Event Viewer > Application, source ENFORIXService, event 20 confirms. |
| Install fails with error **1603** | Setup action failed (data folder, event source, service permissions) | Re-run with a log: `msiexec /i ENFORIX-0.1.0-x64.msi /l*v %TEMP%\enforix-install.log`, then send the log and the diagnostics zip. Search the log for `ENFORIX:`. |
| "ENFORIX needs 64-bit Windows 10 22H2…" | Windows older than build 19044 or 32-bit | Not supported. Update Windows. |
| App shows **"ENFORIX service is not running"** | Service stopped or crashed | `sc query ENFORIXService`; start it in Services. If it stops again, Save diagnostics on that screen. Event Viewer > Application > ENFORIXService shows the reason. |
| App window does not open at all / WebView2 message | WebView2 Runtime missing (some Windows 10 LTSC) | Run `webview2.ps1` from the handover pack as administrator, or install the Evergreen runtime from Microsoft. |
| Administrator from the installer was not created | Password too short, contained the user name or the `"` character | Event 2 or 3 in Event Viewer. A Windows administrator creates it in the ENFORIX setup wizard instead. |
| "too many failed attempts; try again in N minute(s)" | Lockout after 5 wrong passwords (1, 2, 4 … up to 60 minutes) | Wait, or reset with the recovery key. |
| "device key … cannot be decrypted" | ProgramData\ENFORIX copied from another PC or Windows reinstalled | Uninstall with REMOVEDATA=1, reinstall, activate again (the old seat is released in the portal). |
| Installation certificate not in Documents\ENFORIX | Documents redirected to a folder the service cannot reach | A copy is always in `C:\ProgramData\ENFORIX\certificates` (Administrators only). |
| Licence shows **expired** | Past expiry + 15-day grace | Renew in the portal; protection keeps the last verified policy meanwhile. Reports show the licence as FAIL until renewed. |
| A business application is blocked | Policy too strict for this PC | Add a temporary exception (Temporary Exceptions), or Settings > Emergency recovery as a last resort. |

Event IDs (Application log, source **ENFORIXService**): 1 service error/warning · 2 installer administrator not
created · 3 installer administrator fields unreadable · 10 service starting · 20 uninstall refused.
