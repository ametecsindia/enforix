# Server deployment and rollback (Licence Manager, Central, Customer Portal)

Nothing has been deployed. Every step below that touches a public domain, DNS, firewall, production
database, payment gateway or production keys needs Ametecs' explicit approval first
(ACCESS-AND-APPROVALS.md).

## Components
One binary, `licence-manager`, serves up to three listeners, all on loopback behind a TLS reverse proxy:

| Listener | Env | Public name | Exposure |
|---|---|---|---|
| Licence API | `ENFX_LISTEN` (127.0.0.1:8081) | licence.enforix.in | public, **except `/api/v1/admin/*`** which the proxy must block |
| ENFORIX Central | `ENFX_CENTRAL_LISTEN` (127.0.0.1:8082) | central (VPN/office IP only) | staff only |
| Customer Portal | `ENFX_PORTAL_LISTEN` (127.0.0.1:8083) | portal.enforix.in | public |

Plus the static website (`go run ./cmd/enfx-site -out site/`) on any static host, and the update
manifest + MSIs at `https://updates.enforix.in/v1/stable/`.

## Host setup (Ubuntu 24.04 LTS or similar)
1. `apt install postgresql-16 caddy` (or nginx). Create DB and role:
   `createuser enforix_app; createdb -O enforix_app enforix`.
2. User `enforix` (no login shell). Files, mode 0600, owned by `enforix`, **never in Git**:
   - `/etc/enforix/licence.key`: production licence signing key, generated offline (KEY-MANAGEMENT.md).
   - `/etc/enforix/admin.token`: 32+ random bytes (`openssl rand -base64 48`), internal API token.
   - `/etc/enforix/smtp.password`: Google Workspace app password for do-notreply@enforix.in.
   - `/etc/enforix/webhook.secret`: payment gateway webhook secret (when a gateway exists).
3. `/etc/systemd/system/enforix-licence.service`:
```
[Unit]
Description=ENFORIX Licence Manager
After=postgresql.service
[Service]
User=enforix
Environment=ENFX_DB_DSN=postgres://enforix_app@/enforix?host=/run/postgresql
Environment=ENFX_LICENCE_KEY_FILE=/etc/enforix/licence.key
Environment=ENFX_ADMIN_TOKEN_FILE=/etc/enforix/admin.token
Environment=ENFX_SMTP_PASSWORD_FILE=/etc/enforix/smtp.password
Environment=ENFX_LISTEN=127.0.0.1:8081
Environment=ENFX_CENTRAL_LISTEN=127.0.0.1:8082
Environment=ENFX_PORTAL_LISTEN=127.0.0.1:8083
Environment=ENFX_PORTAL_MSI=/srv/enforix/msi/ENFORIX-current-x64.msi
Environment=ENFX_SUPPLIER_GSTIN=<Ametecs GSTIN from accounts>
# Environment=ENFX_PAYMENT_WEBHOOK_SECRET_FILE=/etc/enforix/webhook.secret
# ENFX_PAYMENT_SANDBOX=1 only on a test server, never production
ExecStart=/opt/enforix/current/licence-manager
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
```
4. First Central owner: `sudo -u enforix env ... /opt/enforix/current/licence-manager staff-add -email you@ametecsindia.com -name "Name" -role owner` (prints a one-time password, changed at first sign-in). MFA is OFF by default; an owner turns it on per account or for everyone under Staff accounts. Sign-in is still protected by account lockout (5 wrong passwords) and a limit of 20 attempts per 15 minutes per IP address.
5. Reverse proxy (Caddy example):
```
licence.enforix.in {
  @admin path /api/v1/admin/*
  respond @admin 404
  reverse_proxy 127.0.0.1:8081
}
portal.enforix.in { reverse_proxy 127.0.0.1:8083 }
central.internal.example { @out not remote_ip <office/VPN ranges>
  respond @out 403
  reverse_proxy 127.0.0.1:8082 }
```
   Add per-IP rate limits on `/signin` (portal) and `/login` (Central).
6. E-mail: in Central → Settings check SMTP host `smtp.gmail.com:587`, user/from `do-notreply@enforix.in`. The password stays in the file above.

Database schema is created and migrated automatically at start (additive `CREATE … IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`).

Ametecs server (nginx, step by step): deployment/ametecs/DEPLOY-GUIDE.md.

Docker alternative (compose, Caddy, backups, upgrade and rollback commands): deploy/docker/README.md.

## Releasing a new server version
1. `pg_dump -Fc enforix > /var/backups/enforix-$(date +%F-%H%M).dump` (also nightly, kept 30 days, copied off-host).
2. Copy the new binary to `/opt/enforix/releases/<version>/`, point `/opt/enforix/current` at it, `systemctl restart enforix-licence`.
3. Check `curl -s 127.0.0.1:8081/healthz`, sign in to Central, open the portal.

## Rollback
1. Point `/opt/enforix/current` back to the previous release and restart. Migrations so far are additive, so the previous binary runs on the newer schema; check the release notes of each version before relying on this.
2. Only if data was damaged: stop the service, `pg_restore --clean -d enforix <dump>`, start. Licences issued after the dump stay valid on PCs (they are signed files) but are missing from the database: re-record them from the audit log or re-issue.

## Publishing a desktop update
1. Build and sign the MSI (production code-signing certificate, approval needed).
2. `enfx-keytool manifest -key <offline update key> -msi ENFORIX-x.y.z-x64.msi -version x.y.z -url https://updates.enforix.in/v1/stable/ENFORIX-x.y.z-x64.msi -notes "..." -out manifest.json`
3. Upload the MSI first, then `manifest.json`. Roll back by re-publishing the previous manifest (PCs refuse downgrades, so a bad release is fixed by a newer one).
