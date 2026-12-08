# Known limitations register

| ID | Limitation | Impact | Plan |
|---|---|---|---|
| L-01 | No Windows validation of any control yet | All Windows controls report at best NOT VERIFIED until tested | Windows test VM (WINDOWS-BUILD-AND-TEST.md) |
| L-02 | Device & web controls are machine-wide | Per-user rules/exceptions are reported UNSUPPORTED for them | evaluate per-user HKCU policies |
| L-03 | USB/SD/MTP: no per-device approval yet | Approving one pen drive does not exempt it; warning shown | Device Installation Restrictions adapter |
| L-04 | SD cards share the USB "Removable Disks" class | cannot differ from USB storage | inherent to mechanism |
| L-05 | Web control covers Chrome and Edge only | Firefox/portable browsers bypass; detected (WEB-BYPASS-001) but not blocked | App Control for Business adapter |
| L-06 | Media control = blocking whole streaming services by domain | No per-capability (mic/camera/screen-share per site) control yet; YouTube embeds on other sites not blocked | Chrome/Edge per-origin policies |
| L-07 | Application control not enforced | rules are UNSUPPORTED in reports | WDAC adapter |
| L-08 | Bluetooth, printers, tethering, webcam, mic not enforced | UNSUPPORTED | adapters |
| L-09 | Screen capture & clipboard restriction not offered | — | only if a reliable mechanism is validated |
| L-10 | Local administrators can remove ENFORIX | tamper evident only | use standard accounts |
| L-11 | Device key not TPM-backed | key could be extracted by an admin with offline disk access | CNG/TPM P-256 key |
| L-12 | USB functional probe may not reflect user experience if RSA policy doesn't apply to LocalSystem | could under/over-state | verify W-06 |
| L-13 | Security events for blocked USB/web attempts are not yet captured (Windows/browser block silently) | violation reports will be empty | device-arrival watcher; browser reporting policy |
| L-14 | Offline licences cannot be revoked before expiry | by design | documented |
| L-15 | Central admin API uses an interim shared bearer token, no MFA | must not be exposed publicly | Central Admin milestone |
| L-16 | Website category lists are curated static lists | new sites not covered | template updates |
| L-17 | Windows lifecycle table is static | must be updated with releases | template/regulatory updates |
| L-18 | No desktop UI, installer, updates, portal, website, payments yet | — | next milestones |
