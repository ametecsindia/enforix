# Server deployment, backup and rollback (DRAFT — nothing deployed)

Deployment requires explicit approval and a read-only infrastructure assessment first
(`docs/ACCESS-AND-APPROVALS.md`). No DNS, firewall, package or service changes have been made.

## Proposed layout

| Host name | Serves | Notes |
|---|---|---|
| license.enforix.in | Licence Manager (this milestone) | nginx vhost → 127.0.0.1:8081 |
| portal / central / updates / docs / www | later milestones | separate vhosts; central restricted by IP/VPN |

A single small VM or an isolated container on an existing Ametecs host is enough for the licence API
(see capacity note). Isolation requirements: own OS user, own PostgreSQL database and roles, no shared
credentials with SmartEPT, loopback-only listener.

## Install steps (after approval)

1. `useradd --system --home /opt/enforix enforix`; copy `licence-manager` to `/opt/enforix/bin/` (root-owned, 0755).
2. Licence key: copy from the signing workstation to `/etc/enforix/keys/licence.key` (root:enforix 0640); admin token `openssl rand -base64 48 > /etc/enforix/admin.token` (root:enforix 0640).
3. PostgreSQL: run `db-roles.sql`; migration runs on first start.
4. Install `enforix-licence-manager.service`; `systemctl enable --now enforix-licence-manager`.
5. DNS A record license.enforix.in → server; TLS via certbot; install nginx vhost; `nginx -t && systemctl reload nginx`.
6. Verify: `curl https://license.enforix.in/healthz`, and that `/api/v1/admin/` returns 404 externally.

## Backup

Nightly `pg_dump -Fc enforix` encrypted (age) to off-host storage, 35-day retention; weekly restore test into a scratch DB with `pg_restore` + row counts. Licence key backups per KEY-MANAGEMENT.md (never in DB backups).

## Rollback

Independent of SmartEPT: `systemctl stop enforix-licence-manager`, remove the nginx vhost and reload, restore previous binary or DB dump. Endpoints keep enforcing with their cached licences, so a licence-server outage or rollback does not affect customer protection.

## Capacity (assumptions: refresh every ~7–10 days, update check daily, 1 KB licence)

| PCs | Licence requests/day | Peak req/s (10×avg) | DB size | Notes |
|---|---|---|---|---|
| 1,000 | ~120 | < 0.1 | < 50 MB | |
| 10,000 | ~1,200 | ~0.2 | < 200 MB | |
| 100,000 | ~12,000 | ~1.5 | < 2 GB | still 1 vCPU / 2 GB RAM |

Update bandwidth will dominate (installer ~15 MB × PCs per release); a CDN or object storage
for packages is recommended at > 10,000 PCs. Cost model per §41 to be completed after the
infrastructure assessment.
