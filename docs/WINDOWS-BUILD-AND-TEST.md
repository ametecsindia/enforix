# Windows build, install and validation guide

Nothing in this guide has been executed yet. Results must be recorded in
`docs/TEST-REPORT.md` with evidence; unexecuted tests stay NOT RUN.

## 1. Test environment needed

- Isolated Windows 11 Pro **25H2** VM (and later: Enterprise 25H2, Windows 11 LTSC 2024), x64, TPM 2.0 + Secure Boot enabled, **not** joined to any production domain, no SmartEPT installed (coexistence testing is a later, separate pass).
- Hyper-V or VMware with snapshots. Take a snapshot "clean" before step 3.
- A USB pen drive, an Android phone (MTP), a USB headset, a Bluetooth headset, Chrome and Edge current stable.
- Network access to a test Licence Manager (or use offline activation).

## 2. Build (Linux, macOS or Windows with Go 1.24+)

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=0.1.0-test" -o dist/enforix-service.exe ./cmd/enforix-service
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/enforixctl.exe ./cmd/enforixctl
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/enforix-consolidator.exe ./cmd/enforix-consolidator
```

These are **unsigned development builds**. Defender SmartScreen will warn; do not disable Defender. Test signing: `signtool sign /fd SHA256 /a /f test-cert.pfx` with a self-signed cert trusted only on the VM.

## 3. Manual install (until the MSI exists), elevated PowerShell

```powershell
New-Item -ItemType Directory 'C:\Program Files\ENFORIX' -Force
Copy-Item .\enforix-service.exe, .\enforixctl.exe 'C:\Program Files\ENFORIX\'
# restrict install dir: SYSTEM/Admins full, Users read+execute
icacls 'C:\Program Files\ENFORIX' /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Users:(OI)(CI)RX'
New-Service -Name ENFORIXService -DisplayName 'ENFORIX Security Service' -BinaryPathName '"C:\Program Files\ENFORIX\enforix-service.exe"' -StartupType Automatic -Description 'ENFORIX by AMETECS endpoint policy enforcement'
sc.exe failure ENFORIXService reset= 86400 actions= restart/5000/restart/30000/restart/60000
# only SYSTEM and Administrators may stop/reconfigure the service; users may query
sc.exe sdset ENFORIXService "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
New-EventLog -LogName Application -Source ENFORIXService
New-LocalGroup -Name 'ENFORIX Auditors' -Description 'Read-only access to ENFORIX evidence'
Start-Service ENFORIXService
```

Uninstall (authorised): `enforixctl recovery enter -reason "uninstall"` (removes ENFORIX's policy values), `Stop-Service ENFORIXService`, `sc.exe delete ENFORIXService`, remove the install folder; keep or archive `C:\ProgramData\ENFORIX` per retention policy.

## 4. Test matrix (execute in order, record evidence)

| ID | Test | Expected | Evidence to capture |
|---|---|---|---|
| W-01 | Service starts, `C:\ProgramData\ENFORIX` ACL | Only SYSTEM/Administrators | `icacls` output |
| W-02 | `enforixctl status` as standard user | status shown, role employee | output |
| W-03 | `enforixctl apply banking-recovery-agency` as standard user, and as unelevated admin | access denied | output |
| W-04 | Same, elevated | applied; registry values present | `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices /s` |
| W-05 | Insert USB pen drive as standard user | cannot read/write | screenshot of Explorer error |
| W-06 | USB probe result in `enforixctl verify` | ENFX-DEV-001 PASS, or FAIL if policy does not apply to LocalSystem | output — **decides whether probe must move to a per-user helper** |
| W-07 | USB keyboard, mouse, USB headset | keep working | note |
| W-08 | Android phone MTP | no file access; charging works | screenshot |
| W-09 | Chrome & Edge: youtube.com, netflix.com, facebook.com | blocked page | screenshot + `chrome://policy` |
| W-10 | meet.google.com (audio+video call), teams.microsoft.com, zoom web, SmartDCM web + WebRTC call, banking portal | all work | call recording **not** required; tester note + timestamps |
| W-11 | Exception: `enforixctl exception add -category web_category -domain youtube.com -reason test -minutes 15` | YouTube opens; blocked again after 15 min without user action | timestamps, `events -kind admin` |
| W-12 | Reboot; disconnect network; close all UI | restrictions persist | screenshots |
| W-13 | Delete a policy value with regedit | restored within 15 min; `policy.reconciled` event | events output |
| W-14 | Domain/GPO conflict: pre-set `URLBlocklist\1` by gpedit | ENFORIX leaves it, reports REVIEW | output |
| W-15 | Set clock back 2 days | exceptions don't revive; report shows ENFX-CLK-001 | output |
| W-16 | `enforixctl report -out C:\Temp` | PDF/CSV/.enfxevidence; posture rows match Windows Security app | files |
| W-17 | Consolidator on 3 VMs' evidence + inventory CSV with a 4th PC | 4th = MISSING; edited file = INVALID | PDF |
| W-18 | `enforixctl recovery enter -reason test` | all ENFORIX values gone, foreign values intact | reg export before/after |
| W-19 | Defender full scan of install folder; SmartScreen behaviour | no detections | screenshots |
| W-20 | Idle CPU/RAM of service over 1 h (Performance Monitor) | record baseline; target < 1% CPU, < 60 MB | perfmon CSV |
| W-21 | Offline activation round trip | licence imported, state active | output |

## 5. Known questions to answer on Windows

1. Does Removable Storage Access deny apply to LocalSystem (affects W-06 probe)?
2. Does Windows apply the RSA registry values without `gpupdate`/reboot? (Docs suggest immediate for new device arrivals; already-mounted volumes may need re-plug.)
3. Does `DnsOverHttpsMode=off` interfere with any approved banking portal?
4. Posture script runtime as SYSTEM (target < 30 s) and any AV alerts on PowerShell use.
