# ENFORIX server: Docker deployment package

**Not deployed.** Running this on a public host, pointing DNS at it, opening ports 80/443, or loading the
production licence key needs Ametecs' written approval (docs/ACCESS-AND-APPROVALS.md). The systemd route in
docs/SERVER-DEPLOYMENT.md is an equivalent alternative.

What runs: PostgreSQL 16 (internal network only) · `licence-manager` (Licence API, Customer Portal, ENFORIX
Central) · Caddy (TLS for licence.enforix.in and portal.enforix.in, blocks `/api/v1/admin/*`) · a loopback-only
tunnel for Central (staff reach it over SSH/VPN, never the internet).

Checked here: `docker compose config` is valid. **Not checked:** an actual `docker build` / `up` (no Docker
daemon in the build environment). Do a dry run on a test VM first.

## 1. One-time setup (server in an India region, Ubuntu 24.04, Docker Engine + compose plugin)

```sh
sudo mkdir -p /srv/enforix && cd /srv/enforix
git clone https://github.com/ametecsindia/enforix.git src
cp -r src/deploy/docker/. . && cp .env.example .env          # set ENFORIX_VERSION, ENFX_SUPPLIER_GSTIN
mkdir -p secrets msi backups && chmod 700 secrets
openssl rand -base64 48 > secrets/admin.token
openssl rand -base64 32 | tr -d '/+=' > secrets/db.password
printf '%s' '<Google Workspace app password>' > secrets/smtp.password
# licence.key: production Ed25519 signing key from the offline key ceremony (docs/KEY-MANAGEMENT.md). Never a dev key.
cp /secure/media/licence.key secrets/licence.key
chmod 600 secrets/* && sudo chown -R 65532:65532 secrets          # distroless "nonroot" user
echo "ENFX_DB_DSN=postgres://enforix_app:$(cat secrets/db.password)@db/enforix?sslmode=disable" > db.env && chmod 600 db.env
cp /path/to/ENFORIX-<ver>-x64.msi msi/ENFORIX-current-x64.msi    # signed MSI only
```

## 2. Build and start

```sh
V=$(grep ENFORIX_VERSION .env | cut -d= -f2)
docker build -f src/deploy/docker/Dockerfile --build-arg VERSION=$V -t enforix/licence-manager:$V src
docker compose up -d
docker compose ps                                   # all healthy / running
docker compose exec proxy wget -qO- http://app:8081/healthz   # ok
curl -s -o /dev/null -w '%{http_code}\n' https://licence.enforix.in/api/v1/admin/customers   # must be 404
```

First Central owner (prints a one-time password; MFA is enrolled at first sign-in):

```sh
docker compose run --rm app staff-add -email <owner>@ametecsindia.com -name "<Name>" -role owner
ssh -L 8082:127.0.0.1:8082 <server>                 # then open http://127.0.0.1:8082 on your laptop
```

## 3. Backups (cron, nightly; copy off-host; keep 30 days)

```sh
docker compose exec -T db pg_dump -U enforix_app -Fc enforix > backups/enforix-$(date +%F-%H%M).dump
```

Restore drill once a month on a test VM, never only on paper.

## 4. Upgrade

```sh
docker compose exec -T db pg_dump -U enforix_app -Fc enforix > backups/pre-upgrade-$(date +%F-%H%M).dump
git -C src fetch && git -C src checkout v<new>
docker build -f src/deploy/docker/Dockerfile --build-arg VERSION=<new> -t enforix/licence-manager:<new> src
sed -i 's/^ENFORIX_VERSION=.*/ENFORIX_VERSION=<new>/' .env
docker compose up -d app && docker compose logs --tail=50 app
```

The schema migrates on start (additive only so far).

## 5. Rollback

```sh
sed -i 's/^ENFORIX_VERSION=.*/ENFORIX_VERSION=<previous>/' .env
docker compose up -d app                            # previous image is still on the host
```

Only if data was damaged:

```sh
docker compose stop app
docker compose exec -T db pg_restore -U enforix_app -d enforix --clean < backups/pre-upgrade-<stamp>.dump
docker compose start app
```

Licences issued after that dump remain valid on PCs (signed files) but are missing from the database:
re-record them from the audit log.

## Never on production
`ENFX_PAYMENT_SANDBOX=1`, `ENFX_PORTAL_DEV=1`, dev keys from the build container, secrets in `.env` or Git,
Central published through the proxy. Rate limits and sessions are in PostgreSQL, so more than one `app`
container can run behind a load balancer (docs/CAPACITY-MODEL.md).
