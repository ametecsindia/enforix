# Update the Licence Manager to the full Central Admin (build b477d67)

Only the ENFORIX service (`enforix-licence`) restarts, for about two seconds. No other service on the server is touched.
Database changes are additive (new tables and columns, widened checks), so the old binary still runs if you roll back.

Run as `gulab`:

```bash
# 1. Download the new binary (paste your GitHub token when asked) and check it
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o licence-manager "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/licence-manager?ref=claude/project-thread-ty72z8"; unset T
echo "a5ca585aaf728972ae99e3185e634917b61ef46663ecf5a0ef8c3ccb6f984041  licence-manager" | sha256sum -c -
# must print: licence-manager: OK

# 2. Back up the database and keep the current binary
sudo install -d -m 0700 /var/backups/enforix
sudo -u postgres pg_dump -Fc enforix | sudo tee /var/backups/enforix/before-central-b477d67.dump > /dev/null
sudo cp -p /opt/enforix/bin/licence-manager /opt/enforix/bin/licence-manager.prev

# 3. Install and restart only ENFORIX
sudo install -m 0755 -o root -g root ~/licence-manager /opt/enforix/bin/licence-manager
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
sudo journalctl -u enforix-licence -n 5 --no-pager | grep -o '"version":"[^"]*"'
curl -s -o /dev/null -w "Central %{http_code}\n" http://127.0.0.1:8082/login
```

Expected: `active`, `"version":"b477d67"`, `Central 200`. Then sign in at https://central.enforix.in and open **Settings & system**: every line should be grey except anything you still have to set (for example the supplier GSTIN).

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

## One-time Razorpay setup (needed from build 1726e9a)

Until this is done the portal keeps showing "pay by bank transfer / contact us", and staff can still record offline payments in Central.

**a. In the Razorpay Dashboard** (start in *Test mode*, switch to *Live* when ready):
1. *Account & Settings → API Keys*: generate a key. Note the Key ID (`rzp_test_…` or `rzp_live_…`) and Key Secret.
2. *Subscriptions*: make sure the product is enabled on the account (needed for auto-renew).
3. *Account & Settings → Webhooks → Add new webhook*:
   - URL: `https://portal.enforix.in/webhooks/razorpay`
   - Secret: make up a long random string, for example from `openssl rand -hex 24`.
   - Active events: `payment_link.paid`, `subscription.activated`, `subscription.charged`, `subscription.pending`, `subscription.halted`, `subscription.cancelled`, `subscription.completed`, `refund.processed`.

**b. On the server**, put the keys in a file only root and the ENFORIX service can read. Type the values into the editor yourself; never paste them in chat or Git.

```bash
sudo install -m 0640 -o root -g enforix /dev/null /etc/enforix/razorpay.json
sudo nano /etc/enforix/razorpay.json
#   {"key_id":"rzp_test_XXXX","key_secret":"XXXX","webhook_secret":"XXXX"}
sudo ls -l /etc/enforix/razorpay.json          # -rw-r----- root enforix
sudo grep -q "^ENFX_RAZORPAY_FILE=" /etc/enforix/enforix.env || echo 'ENFX_RAZORPAY_FILE=/etc/enforix/razorpay.json' | sudo tee -a /etc/enforix/enforix.env
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
sudo journalctl -u enforix-licence -n 20 --no-pager | grep -i razorpay
```

Expected: `active`, then a log line saying Razorpay is enabled in `test` (or `live`) mode. In Central, **Settings & system** shows "Razorpay payments" and **Orders** shows the mode and the webhook address.

Test-mode payments create SBX- (sandbox) invoices that never use real GST numbers. To go live, replace the three values in the same file with the live key and the live webhook's secret, then `sudo systemctl restart enforix-licence`.
