# ENFORIX server setup on the Ametecs server (35.200.195.98)

Sets up three new sites next to the live enforix.in website:

| Address | What it is | Who can open it |
|---|---|---|
| https://licence.enforix.in | Licence server for ENFORIX PCs | Internet (admin parts blocked) |
| https://portal.enforix.in | Customer Portal | Internet |
| https://updates.enforix.in | Update files for ENFORIX PCs | Internet (static files only) |
| ENFORIX Central (staff console) | Only on the server itself, port 8082 | You, through an SSH tunnel. Never public |

Rules while doing this:

* Copy each grey box exactly and paste it into the SSH window as one block. If any command prints an
  error in red or the word `failed`, **stop** and send the output to Claude.
* Nothing here restarts PHP, MongoDB, Redis, pm2, supervisor, SmartEPT or any other app.
  nginx is only *reloaded* (no downtime), the same as when you set up the website.
* No firewall changes. Ports 80 and 443 are already open for the website, and that's all we use.
* Private keys stay on the server. Never paste a `.key` file anywhere (chat, e-mail, Git).

---

## Step 1. Get the files onto the server

No WinSCP needed: the server downloads them from the private GitHub repo with a short-lived token.

1. On your PC open https://github.com/settings/personal-access-tokens/new (signed in as ametecsindia).
   Name `enforix server download`, Expiration **7 days**, Repository access **Only select repositories**
   > `ametecsindia/enforix`, Permissions > Repository permissions > **Contents: Read-only**.
   Click *Generate token* and copy it.
2. In the SSH window paste this box. When it asks, paste the token (nothing shows while you paste) and press Enter:

```
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o enforix-deploy.tar.gz "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/enforix-deploy.tar.gz?ref=c6edf370ed9ad63aba5d484127bea47b31796f69"; unset T
echo "38fa707dc2fdb2a46bbef1e717dcf9a22cce53d070397364cf178227c94cafc4  enforix-deploy.tar.gz" | sha256sum -c && tar -xzf enforix-deploy.tar.gz && cd ~/enforix-deploy && sha256sum -c SHA256SUMS
```

Every line must end in `OK`. Then delete the token at https://github.com/settings/personal-access-tokens.

## Step 2. PostgreSQL (database)

If `psql --version` printed a version earlier and `systemctl is-active postgresql` said `active`,
**skip to Step 3**. Otherwise install it (this only adds PostgreSQL; `NEEDRESTART_MODE=l` makes sure
Ubuntu does not restart any other service afterwards):

```
sudo apt-get update
sudo env NEEDRESTART_MODE=l apt-get install -y postgresql
systemctl is-active postgresql
```

The last line must say `active`.

## Step 3. ENFORIX user, folders and program files

```
sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin enforix
sudo install -d -o root -g root -m 0755 /opt/enforix/bin /srv/enforix/msi /srv/enforix/updates/v1/stable
sudo install -d -o root -g enforix -m 0750 /etc/enforix
sudo install -o root -g root -m 0755 ~/enforix-deploy/licence-manager ~/enforix-deploy/enfx-keytool /opt/enforix/bin/
sudo install -o root -g enforix -m 0640 ~/enforix-deploy/enforix.env /etc/enforix/enforix.env
```

## Step 4. ENFORIX database

Makes its own database and its own database user. Other apps' databases are not touched.

```
cd /tmp
sudo -u postgres createuser enforix
sudo -u postgres createdb -O enforix enforix
cd ~
```

## Step 5. Production keys (made on the server, by you)

```
sudo install -d -o root -g root -m 0700 /root/enforix-keys
sudo /opt/enforix/bin/enfx-keytool gen -purpose licence -out /root/enforix-keys/licence.key
sudo /opt/enforix/bin/enfx-keytool gen -purpose update  -out /root/enforix-keys/update.key
sudo install -o root -g enforix -m 0640 /root/enforix-keys/licence.key /etc/enforix/licence.key
sudo sh -c 'umask 027; openssl rand -base64 48 > /etc/enforix/admin.token'
sudo chgrp enforix /etc/enforix/admin.token
sudo cat /root/enforix-keys/licence.key.pub.pem /root/enforix-keys/update.key.pub.pem
```

The last command shows two **public** keys (`BEGIN PUBLIC KEY`). Public keys are safe to share:
**send both to Claude**, together with the two "key id" lines printed above. The Windows ENFORIX
client has to be rebuilt to trust them (the current 0.1.1 client trusts only the test key, so it will
not accept licences from this server yet).

Backup: copy the folder `/root/enforix-keys` to an encrypted USB drive kept in a safe. If the
licence key is lost, every customer PC has to be re-licensed. Do not keep this backup on a laptop or
in cloud drives.

## Step 6. Start the ENFORIX service

```
sudo install -o root -g root -m 0644 ~/enforix-deploy/enforix-licence.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now enforix-licence
sleep 3; systemctl is-active enforix-licence; curl -s http://127.0.0.1:8081/healthz; echo
```

You should see `active` and `ok`. If not, send Claude the output of
`sudo journalctl -u enforix-licence -n 40 --no-pager`.

## Step 7. nginx sites

```
for s in licence portal updates; do sudo install -m 0644 ~/enforix-deploy/$s.enforix.in.conf /etc/nginx/sites-available/$s.enforix.in; sudo ln -sf /etc/nginx/sites-available/$s.enforix.in /etc/nginx/sites-enabled/$s.enforix.in; done
sudo nginx -t
```

Only if `nginx -t` says `syntax is ok` and `test is successful`:

```
sudo systemctl reload nginx
```

If `nginx -t` fails, do **not** reload; send the output to Claude. (To undo: run Step 11's first box.)

## Step 8. HTTPS certificates

```
sudo certbot --nginx -d licence.enforix.in -d portal.enforix.in -d updates.enforix.in
```

If it asks about redirecting HTTP to HTTPS, choose **Redirect**.

## Step 9. Check from your PC's browser

| Open this | You should see |
|---|---|
| https://licence.enforix.in/healthz | `ok` |
| https://licence.enforix.in/api/v1/admin/settings/smtp | `404 Not Found` (blocked, correct) |
| https://portal.enforix.in | ENFORIX Customer Portal sign-in page |
| https://updates.enforix.in/v1/stable/manifest.json | `404 Not Found` for now (nothing published yet, correct) |
| http://35.200.195.98:8082 | Must **not** open (Central is private, correct) |

## Step 10. First Central owner account and signing in to Central

Replace the e-mail and name, then run:

```
cd /tmp && sudo -u enforix env ENFX_DB_DSN='postgres://enforix@/enforix?host=/run/postgresql' /opt/enforix/bin/licence-manager staff-add -email YOUR-NAME@ametecsindia.com -name "Your Name" -role owner; cd ~
```

It prints a **one-time password**. Keep it for the next minute only.

Central is reached through an SSH tunnel, so it is never on the internet:

* **PuTTY:** before connecting, go to *Connection > SSH > Tunnels*: Source port `8082`,
  Destination `127.0.0.1:8082`, click *Add*, then connect as usual.
* **Windows PowerShell / Terminal:** `ssh -L 8082:127.0.0.1:8082 gulab@35.200.195.98`
  (add `-i <your key file>` if you normally use one).

Keep that SSH window open, then open **http://localhost:8082** in Chrome or Edge (type `localhost`,
not the IP). Sign in with the one-time password, set a new password, and add the key shown to
Google/Microsoft Authenticator (enter the key manually).

Then in Central > Settings > E-mail: server `smtp.gmail.com`, port `587`, username and from address
`do-notreply@enforix.in`. Save. (Sending stays off until Step 12.)

## Step 11. If you need to undo everything

```
sudo systemctl disable --now enforix-licence
sudo rm -f /etc/nginx/sites-enabled/licence.enforix.in /etc/nginx/sites-enabled/portal.enforix.in /etc/nginx/sites-enabled/updates.enforix.in
sudo nginx -t && sudo systemctl reload nginx
```

The database and keys stay in place, so you can switch it back on later.

## Step 12 (later). E-mail password

Until this is done, **customers cannot sign up on the portal** (the verification code e-mail cannot be
sent) and Central password-reset e-mails don't go out. When you have the Google Workspace *app
password* for do-notreply@enforix.in:

```
sudo sh -c 'umask 027; cat > /etc/enforix/smtp.password'
```

Paste the password, press **Enter**, then **Ctrl+D**. Then:

```
sudo chgrp enforix /etc/enforix/smtp.password
sudo sed -i 's/^#ENFX_SMTP_PASSWORD_FILE/ENFX_SMTP_PASSWORD_FILE/' /etc/enforix/enforix.env
sudo systemctl restart enforix-licence
```

## Step 13 (later). GSTIN, installer, payments

* **GSTIN on invoices:** `sudo nano /etc/enforix/enforix.env`, fill in `ENFX_SUPPLIER_GSTIN=`, save,
  `sudo systemctl restart enforix-licence`.
* **Installer for portal downloads:** only after the client is rebuilt with your public keys (Step 5).
  Upload the new MSI with WinSCP to your home folder, then
  `sudo install -m 0644 ~/ENFORIX-x.y.z-x64.msi /srv/enforix/msi/ENFORIX-current-x64.msi`.
  Until then the portal says "installer not available, contact support".
* **Payments:** there is no payment gateway. The portal tells customers to open a support ticket to pay.
  Do not turn on `ENFX_PAYMENT_SANDBOX` on this public server: its test "Pay" button hands out real
  licences for free.

## Step 14. Nightly database backup (recommended)

```
sudo install -d -o postgres -g postgres -m 0700 /var/backups/enforix
echo '30 2 * * * postgres pg_dump -Fc enforix > /var/backups/enforix/enforix-$(date +\%F).dump && find /var/backups/enforix -name "*.dump" -mtime +30 -delete' | sudo tee /etc/cron.d/enforix-backup
```

Keeps 30 days of backups on the server. Ask Claude when you want a way to copy them off the server.

## Step 15. Central on the web (central.enforix.in)

Owner decision 2026-12-09: Central is opened on its own web address instead of the SSH tunnel.

1. In your domain's DNS add an **A record**: `central` -> `35.200.195.98`.
2. On the server:

```
cat > ~/enforix-deploy/central.enforix.in.conf <<'CONF'
# /etc/nginx/sites-available/central.enforix.in
# ENFORIX Central (staff console), public by owner decision 2026-12-09.
# Protection: password, account lockout after failed sign-ins, rate limits below,
# authenticator (MFA) when switched on.
# certbot --nginx adds the HTTPS (443) part to this file.
limit_req_zone $binary_remote_addr zone=enfx_central_login:10m rate=10r/m;
limit_req_zone $binary_remote_addr zone=enfx_central:10m rate=120r/m;

server {
    listen 80;
    server_name central.enforix.in;

    client_max_body_size 256k;
    access_log /var/log/nginx/enforix-central.access.log;
    error_log  /var/log/nginx/enforix-central.error.log;

    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Robots-Tag "noindex, nofollow" always;

    limit_req_status 429;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;

    # Central has no use for the licence admin API over HTTP.
    location /api/ { return 404; }

    location ~ ^/(login|mfa|password)$ {
        limit_req zone=enfx_central_login burst=5 nodelay;
        proxy_pass http://127.0.0.1:8082;
    }
    location / {
        limit_req zone=enfx_central burst=60 nodelay;
        proxy_pass http://127.0.0.1:8082;
    }
}
CONF
```

```
sudo install -m 0644 ~/enforix-deploy/central.enforix.in.conf /etc/nginx/sites-available/central.enforix.in
sudo ln -sf /etc/nginx/sites-available/central.enforix.in /etc/nginx/sites-enabled/central.enforix.in
sudo nginx -t && sudo systemctl reload nginx
sudo env PYTHONPATH=/usr/lib/python3/dist-packages certbot --nginx -d central.enforix.in
```

3. Open https://central.enforix.in and sign in.

## Certbot fix on this server (automatic renewals)

A newer Python `cryptography` package in /usr/local breaks certbot. Run it as shown above, and make the
automatic renewal use the same fix (once):

```
sudo mkdir -p /etc/systemd/system/certbot.service.d
printf '[Service]\nEnvironment=PYTHONPATH=/usr/lib/python3/dist-packages\n' | sudo tee /etc/systemd/system/certbot.service.d/pythonpath.conf
sudo systemctl daemon-reload
sudo env PYTHONPATH=/usr/lib/python3/dist-packages certbot renew --dry-run
```

The last line must end with "Congratulations, all simulated renewals succeeded".
