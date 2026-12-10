# Update the Licence Manager (build 4a33259: free trial for every e-mail type)

Build 4a33259 = 331faee (₹999 Standard licence, sales@ametecsindia.com, forgot-password fix) plus: any verified e-mail address, including Gmail, Yahoo and Outlook, can now download ENFORIX with the free trial. The other trial limits stay: one trial per customer account and one trial per PC (hardware hash), so reinstalling or signing up again on the same PC does not give a new trial.

Only the ENFORIX service (`enforix-licence`) restarts, for about two seconds. No other service on the server is touched. No database change beyond what 331faee already does (if you skipped 331faee: every subscription's plan becomes `standard`; the old binary still starts if you roll back).

Publish the ENFORIX 0.1.6 Windows installer in Central → Releases & updates (and as the portal download) — 0.1.5 or newer is required for the Standard licence.

Run as `gulab`:

```bash
# 1. Download the new binary (paste your GitHub token when asked) and check it
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o licence-manager "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/licence-manager?ref=claude/project-thread-9f5ttr"; unset T
echo "9c0b1dbb5db77561632cec2bec193722cc32d9cf39ac2caa87dade2b46b8e7f2  licence-manager" | sha256sum -c -
# must print: licence-manager: OK

# 2. Back up the database and keep the current binary
sudo install -d -m 0700 /var/backups/enforix
sudo -u postgres pg_dump -Fc enforix | sudo tee /var/backups/enforix/before-4a33259.dump > /dev/null
sudo cp -p /opt/enforix/bin/licence-manager /opt/enforix/bin/licence-manager.prev

# 3. Install and restart only ENFORIX
sudo install -m 0755 -o root -g root ~/licence-manager /opt/enforix/bin/licence-manager
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
sudo journalctl -u enforix-licence -n 5 --no-pager | grep -o '"version":"[^"]*"'
curl -s -o /dev/null -w "Central %{http_code}\n" http://127.0.0.1:8082/login
curl -s -o /dev/null -w "Portal %{http_code}\n" http://127.0.0.1:8083/signin
```

Expected: `active`, `"version":"4a33259"`, `Central 200`, `Portal 200`. Then sign in to the portal with a Gmail account and open **Download & free trial**: the red "personal e-mail address" box is gone and **Download ENFORIX with free trial** is offered.

## Roll back (only if something is wrong)

```bash
sudo install -m 0755 -o root -g root /opt/enforix/bin/licence-manager.prev /opt/enforix/bin/licence-manager && sudo systemctl restart enforix-licence
```

## One-time setup for uploading installers from Central (Releases & updates)

Lets the ENFORIX service write only the two installer folders, and lets nginx accept up to 300 MB on the upload address only. `nginx reload` is graceful: other sites keep running.

```bash
sudo install -d /etc/systemd/system/enforix-licence.service.d
printf '[Service]\nReadWritePaths=/srv/enforix/msi /srv/enforix/updates/v1/stable\n' | sudo tee /etc/systemd/system/enforix-licence.service.d/uploads.conf
sudo chown enforix:enforix /srv/enforix/msi /srv/enforix/updates/v1/stable /srv/enforix/msi/ENFORIX-current-x64.msi
sudo systemctl daemon-reload && sudo systemctl restart enforix-licence && systemctl is-active enforix-licence

sudo cp -p /etc/nginx/sites-available/central.enforix.in ~/central.enforix.in.bak
sudo sed -i '0,/^    location \/ {/s//    location = \/releases\/upload {\n        client_max_body_size 300m;\n        proxy_read_timeout 600s;\n        proxy_send_timeout 600s;\n        limit_req zone=enfx_central burst=60 nodelay;\n        proxy_pass http:\/\/127.0.0.1:8082;\n    }\n    location \/ {/' /etc/nginx/sites-available/central.enforix.in
grep -c 'releases/upload' /etc/nginx/sites-available/central.enforix.in
sudo nginx -t && sudo systemctl reload nginx
```

Expected: `active`, then `1`, then `syntax is ok` / `test is successful`. If `nginx -t` fails, put the backup back: `sudo cp -p ~/central.enforix.in.bak /etc/nginx/sites-available/central.enforix.in && sudo nginx -t`.

## One-time nginx change for ticket attachments and password reset (needed from build bea4608)

Ticket attachments are up to 5 MB, so the portal and Central accept requests up to 6 MB (the app itself enforces 5 MB per file and checks the type). The portal's sign-in rate limit also covers the new "forgot password" and "reset" pages. `nginx reload` is graceful.

```bash
sudo cp -p /etc/nginx/sites-available/portal.enforix.in ~/portal.enforix.in.bak
sudo cp -p /etc/nginx/sites-available/central.enforix.in ~/central.enforix.in.bak2
sudo sed -i 's/client_max_body_size 1m;/client_max_body_size 6m;/; s/(signin|signup|verify)\$/(signin|signup|verify|forgot|reset)$/' /etc/nginx/sites-available/portal.enforix.in
sudo sed -i 's/client_max_body_size 256k;/client_max_body_size 6m;/' /etc/nginx/sites-available/central.enforix.in
grep -c 'client_max_body_size 6m' /etc/nginx/sites-available/portal.enforix.in /etc/nginx/sites-available/central.enforix.in
grep -c 'forgot|reset' /etc/nginx/sites-available/portal.enforix.in
sudo nginx -t && sudo systemctl reload nginx
```

Expected: both files `:1`, then `1`, then `syntax is ok` / `test is successful`. If `nginx -t` fails, put the backups back (`~/portal.enforix.in.bak`, `~/central.enforix.in.bak2`) and run `sudo nginx -t` again.

## Razorpay setup (from build bf53968: in Central, no server file)

An **owner** enters the keys in Central → **Settings & system → Payments (Razorpay)**: Key ID, Key Secret and Webhook Secret. Secrets are stored encrypted (key derived from /etc/enforix/admin.token) and never shown again; changes apply at once without a restart. **Test connection** checks the keys with Razorpay. The same card shows the webhook URL and the 8 events with Copy buttons.

In the Razorpay Dashboard (start in Test mode): create the API key, turn on Subscriptions, and add the webhook `https://portal.enforix.in/webhooks/razorpay` with a secret you make up (for example `openssl rand -hex 24`) and the 8 events shown in Central.

Optional override: if `ENFX_RAZORPAY_FILE=/etc/enforix/razorpay.json` (root:enforix 0640, `{"key_id","key_secret","webhook_secret"}`) is in /etc/enforix/enforix.env, that file wins over Central and Central says so. To hand control to Central, remove it:

```bash
sudo sed -i '/^ENFX_RAZORPAY_FILE=/d' /etc/enforix/enforix.env
sudo shred -u /etc/enforix/razorpay.json
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
```
