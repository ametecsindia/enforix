# Hardening checklist

Tick every line before a customer or production deployment. "Verified by" must be a person, not a Linux test run.

## Endpoint (each Windows PC)

| # | Check | How to verify | Verified by |
|---|---|---|---|
| E1 | Windows edition is Pro / Enterprise / Education (Home is not supported for device control) | `winver` | |
| E2 | MSI is Authenticode-signed with the production certificate | `Get-AuthenticodeSignature .\ENFORIX-*.msi` shows Valid | |
| E3 | Service runs as LocalSystem, start type Automatic | `sc qc ENFORIXService` | |
| E4 | `C:\ProgramData\ENFORIX` ACL: Administrators + SYSTEM full, Users none | `icacls C:\ProgramData\ENFORIX` | |
| E5 | `C:\Program Files\ENFORIX` not writable by Users | `icacls "C:\Program Files\ENFORIX"` | |
| E6 | ENFORIX administrator created; recovery key printed and stored offline (not on the PC) | Settings > Administrator | |
| E7 | Standard users cannot change policy or uninstall (try from a non-admin account) | Policies page is read-only; `msiexec /x` refused | |
| E8 | Uninstall needs in-app authorisation or `UNINSTALLKEY` | Event Log, ENFORIX source, id 20 on refusal | |
| E9 | Licence is a customer licence (not evaluation / dev key) | About page shows licence type and expiry | |
| E10 | Update public key in the build is the production key (not the dev key) | About page or `enforixctl status`; compare with the release record | |
| E11 | No inbound firewall rule added by ENFORIX | `Get-NetFirewallRule -DisplayName *ENFORIX*` empty | |
| E12 | Clock is NTP-synchronised (CERT-In 2022 log time accuracy) | `w32tm /query /status` | |
| E13 | Audit mode first, then enforce, after the customer signs off exceptions | Policies page mode | |

## Server (Licence Manager, Central, Portal)

| # | Check | How to verify | Verified by |
|---|---|---|---|
| S1 | Only 443 open to the internet; 8081-8083 bound to 127.0.0.1 | `ss -tlnp`, cloud firewall rules | |
| S2 | Reverse proxy blocks `/api/v1/admin/*` from the internet | `curl https://lic.enforix.in/api/v1/admin/customers` returns 403 | |
| S3 | Central reachable only over VPN / private network | external curl to Central fails | |
| S4 | TLS 1.2+ with valid certificates on all public hosts | SSL Labs grade A | |
| S5 | Licence signing key: 0600, owned by service user, not in Git or backups in clear | `ls -l`, backup policy | |
| S6 | `ENFX_PAYMENT_SANDBOX` and `ENFX_PORTAL_DEV` unset in production | `systemctl show -p Environment` | |
| S7 | `ENFX_SUPPLIER_GSTIN` set to the confirmed Ametecs GSTIN; SAC confirmed by accounts | invoice PDF | |
| S8 | SMTP app password only in `ENFX_SMTP_PASSWORD_FILE` (0600) | file perms | |
| S9 | PostgreSQL: app role has no superuser, local socket only, daily encrypted backup tested by restore | `\du`, restore drill | |
| S10 | Central staff accounts created with `licence-manager staff-add`; default/test accounts removed | Central > Staff | |
| S11 | OS patched, unattended security updates on, SSH key-only, no root login | `sshd -T` | |
| S12 | Logs retained 180 days in India (CERT-In 2022) | journald / log shipping config | |
