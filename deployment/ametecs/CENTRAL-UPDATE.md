# Update the Licence Manager (build 076c8bb: 1f8c70d + optional two-step sign-in for the Customer Portal)

Build 076c8bb = 1f8c70d (below) plus **two-step sign-in (MFA) in the Customer Portal. It is OFF by default for everyone.** Nothing changes for any customer until they turn it on.

- **Each portal user** can turn it on in Portal → Account & team → *Two-step sign-in* → *Set up two-step sign-in*: scan the QR code with Google/Microsoft Authenticator (or type the key), type the 6-digit code, save the 10 one-time recovery codes. After that, sign-in asks for the code after the password. A recovery code works once if the phone is lost. They can make new recovery codes or turn it off (password + code).
- **The account owner** (the first person who signed up for that organisation) sees *Require it for everyone*. Then every colleague must set up the app at their next sign-in, and nobody can turn it off. *Make it optional again* undoes it. The owner can *Reset two-step* for a colleague who lost their phone.
- **Central** → customer page → *Customer portal users*: shows "two-step on" per person and a line when the customer requires it. **Reset two-step** (admin or owner) turns it off for that person and signs them out. Do this only after confirming who is asking (for example by phone). It is in the Audit log.
- **Central staff MFA** works as before (off by default; Staff accounts → turn on per person or for everyone). The set-up screen now shows a QR code as well as the key.

Database change (automatic at start): new columns `portal_users.totp_secret / mfa_on / mfa_codes`, `customers.portal_mfa_required`, `portal_sessions.mfa`, all defaulting to "off". Nobody is signed out by this update. Rollback to 1f8c70d works (the old build ignores the new columns, so two-step sign-in simply stops being asked).

Run as `gulab`:

```bash
# 1. Download the file (paste your GitHub token when asked) and check it
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o licence-manager "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/licence-manager?ref=ab6b3bfed27c7dc0d7b298d85e0c9f983e0bd447"; unset T
echo "b0c3a3e45fdec9e2fbdfe549300b6ae9380164a1329cb49dead80c6ca941394d  licence-manager" | sha256sum -c -
# must print: licence-manager: OK

# 2. Back up the database and keep the current file
sudo install -d -m 0700 /var/backups/enforix
cd /tmp && sudo -u postgres pg_dump -Fc enforix | sudo tee /var/backups/enforix/before-076c8bb.dump > /dev/null; cd ~
sudo cp -p /opt/enforix/bin/licence-manager /opt/enforix/bin/licence-manager.prev

# 3. Install and restart only ENFORIX (about two seconds)
sudo install -m 0755 -o root -g root ~/licence-manager /opt/enforix/bin/licence-manager
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
sudo journalctl -u enforix-licence -n 5 --no-pager | grep -o 'version=[0-9a-f]*'
curl -s -o /dev/null -w "Central %{http_code}\n" http://127.0.0.1:8082/login
curl -s -o /dev/null -w "Portal %{http_code}\n" http://127.0.0.1:8083/signin
```

Expected: `licence-manager: OK`, `active`, `version=076c8bb`, `Central 200`, `Portal 200`.

If something goes wrong: `sudo install -m 0755 /opt/enforix/bin/licence-manager.prev /opt/enforix/bin/licence-manager && sudo systemctl restart enforix-licence`.

If 1f8c70d is not installed yet, this build includes it, but its step about `enfx-keytool` (below) is still needed once.

---

# Earlier: build 1f8c70d

Build 1f8c70d = 6bb74e5 (below) plus:

- **Free-trial dates**: a trial PC's licence now says *Valid from* = that PC's own trial start (it showed the date the customer's trial pool was created, e.g. "10 Dec" for a trial that began on 12 Dec). Licences and the customer page show trial pools as "3 days per PC" (the Settings value) instead of the pool's 5-year dates ("→ 2031, 1823 days left").
- **Delete customer** (owner only, customer page → Delete customer, type the exact name + reason): revokes all its PC licences (PCs on ENFORIX 0.1.14 show REVOKED within about 5 minutes and keep their last policy), stops its activation codes, cancels unpaid orders, disables its portal users and frees their e-mail addresses and company domain for a new sign-up. Invoices, credit notes, tickets, free-trial records and the audit log are kept (GST law). It disappears from Customers, Licences and PCs; Customers → status "Deleted" still lists it.
- **Temporary e-mail addresses refused** at portal sign-up, team invites and the free-trial download: ~11,000 known domains (public CC0 list) plus domains with no mail server. Gmail/Outlook/company mail stay allowed. New Central page **Temporary e-mail** (menu, Sales): search the list, add your own domains or "always accept" ones, **Check** an address, **Check existing accounts**, and **Check for new domains** (downloads the public list from raw.githubusercontent.com and only ADDS new domains, never removes). Customers list: "Temporary e-mail" badge and filter.
- **Reports & exports → Top customers** now lists customers by invoiced value, then amount awaiting payment, then PCs, with columns PCs, Orders, Invoiced, Awaiting (it was empty until the first GST invoice).
- **Sign-in, sign-up, forgot and reset pages** (portal and Central): the dark brand panel stays full height and in view while a long form scrolls (phones unchanged).
- **Audit log**: Action and Detail in plain words (e.g. "Customer deleted" / Name: … Reason: … PCs revoked: 1) and the table wraps instead of scrolling sideways. The raw JSON is still in Export CSV.
- **PCs list** shows PCs of deleted customers with a red "customer deleted" label, so the Released/Revoked tiles match the list. Licences and Dashboard counts leave deleted customers out, like their lists. Customers has a Deleted tile.
- Licence check-in limit raised from 30 to 120 requests per minute per network (ENFORIX 0.1.14 checks every 5 minutes, so offices up to ~600 PCs behind one internet address are fine). The revoke confirmation text no longer says PCs "stop being protected" (they keep the last policy).

Database change (automatic at start): the customer status check now also allows `deleted`. Rollback to 6bb74e5 still works (it would just list deleted customers again).

**Outgoing internet** for "Check for new domains": the server must reach `https://raw.githubusercontent.com` (it already reaches GitHub for these updates). Nothing in nginx changes.

Run as `gulab`:

```bash
# 1. Download the two files (paste your GitHub token when asked) and check them
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && for f in licence-manager enfx-keytool; do curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o $f "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/$f?ref=claude/project-thread-tsls73"; done; unset T
printf '%s\n' "73e485552ea9d8e0f50fc20c96e290eab91f7f30c619fd7410abb96f21534480  licence-manager" "ea07a02c0cf935cebf594e049f527e799f89f50902f28ef82b9685e1022ef447  enfx-keytool" | sha256sum -c -
# must print: licence-manager: OK and enfx-keytool: OK

# 2. Back up the database and keep the current file
sudo install -d -m 0700 /var/backups/enforix
cd /tmp && sudo -u postgres pg_dump -Fc enforix | sudo tee /var/backups/enforix/before-1f8c70d.dump > /dev/null; cd ~
sudo cp -p /opt/enforix/bin/licence-manager /opt/enforix/bin/licence-manager.prev

# 3. Install and restart only ENFORIX (about two seconds)
sudo install -m 0755 -o root -g root ~/licence-manager /opt/enforix/bin/licence-manager
sudo install -m 0755 -o root -g root ~/enfx-keytool /opt/enforix/bin/enfx-keytool
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
sudo journalctl -u enforix-licence -n 5 --no-pager | grep -o 'version=[0-9a-f]*'
curl -s -o /dev/null -w "Central %{http_code}\n" http://127.0.0.1:8082/login
curl -s -o /dev/null -w "Portal %{http_code}\n" http://127.0.0.1:8083/signin
curl -s -o /dev/null -w "Public list %{http_code}\n" https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf
```

Expected: `OK` twice, `active`, `version=1f8c70d`, `Central 200`, `Portal 200`, `Public list 200`.

If 6bb74e5 or an older build is still installed, the steps for those builds (update signer, nginx) further down are still needed once; running them again is safe.

---

# Earlier: build 6bb74e5

Build 6bb74e5 = c852da2 plus: portal Forgot password says plainly whether a link was sent (unknown e-mail: red "no portal account, nothing sent" with a pointer to the ENFORIX app's own Forgot password; success: "Link sent to …").

Build c852da2 = d83d157 (publish updates from Central + Application log, below) plus:

- **Renew and add PCs by paying**: customers use Portal → PCs & licences → **Renew** (1-3 years) or **Add PCs** (charged only for the days left to the licence end date), then pay online (Razorpay, when keys are set) or ask for bank transfer details. In Central, customer → Manage → **Renew with a paid order** / **Add PCs with a paid order** (optional negotiated price). When the payment is recorded the licence changes at once and a GST invoice is issued, so it counts in Reports. Database: three new columns on `orders` (automatic; the old binary ignores them).
- **Customers, customer page and Licences made easy**: short IDs with a Copy button, plain statuses ("awaiting payment"), a PCs-in-use bar, dates on one line with days left, and every row action in one **Manage** menu; revoke and cancel sit in a red Danger zone, need a reason and ask "are you sure". Orders get the same Manage menu.
- **New look for Central and the customer portal**: grouped Central menu (Sales, Service, Insight, Administration), title bar with your name and Sign out, an "i" help icon beside every page title, cleaner tables, forms, buttons and status tags, "Nothing here yet" in empty tables, a Menu button on phones, redesigned sign-in pages.
- **Security**: forms sent from another website are refused; HSTS, clickjacking and browser-permission headers on every page; session cookies locked to the exact site (`__Host-`); a plain error page instead of a crash; portal limits on sign-in, sign-up, forgot-password and verification e-mails per network/account; portal passwords must mix letters with numbers or symbols, cannot be a common password and cannot contain the e-mail name (existing passwords keep working); Central sign-outs are in the audit log.
- **Once after the update everybody is signed out** (staff and customers) because the session cookie name changed. Just sign in again.

If d83d157 is already installed, step 3's publish-service lines just rewrite the same files: safe to run again.

Also in d83d157:

- **Central → Releases & updates**: upload the MSI and it becomes the portal download and the automatic update for installed PCs. No server command. Optional "What's new" text (shown on PCs) and "Security fix". Older uploads have **Make automatic update**. The update key stays in /root/enforix-keys: a small root-only service (`enforix-publish`) signs when Central asks; the web service never reads the key.
- **Central → Application log** (admin and owner): every request, sign-in, failed sign-in, PC activation and check-in, refused request with the reason, audit action, e-mail sent or failed, kept 30 days (survives restarts). Filters by level and text. No passwords, codes or tokens.
- **Central → Audit log → Verify audit trail**: changed, removed or inserted audit entries are reported.

Database change (automatic at start, under a second): new table `app_log`; two new columns on `audit_log`, one trigger, one `settings` row. Rollback to the old binary still works. Only `enforix-licence` restarts, for about two seconds.

Run as `gulab` (the "could not change directory to /home/gulab" line from the backup step is harmless):

```bash
# 1. Download the two files (paste your GitHub token when asked) and check them
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && for f in licence-manager enfx-keytool; do curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o $f "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/$f?ref=claude/project-thread-ywxizy"; done; unset T
printf '%s\n' "9deeb3f1dc637b6fe8145d9e94355213492de9cf3da4009770e33f245acff897  licence-manager" "ea07a02c0cf935cebf594e049f527e799f89f50902f28ef82b9685e1022ef447  enfx-keytool" | sha256sum -c -
# must print: licence-manager: OK and enfx-keytool: OK

# 2. Back up the database and keep the current files
sudo install -d -m 0700 /var/backups/enforix
cd /tmp && sudo -u postgres pg_dump -Fc enforix | sudo tee /var/backups/enforix/before-6bb74e5.dump > /dev/null; cd ~
sudo cp -p /opt/enforix/bin/licence-manager /opt/enforix/bin/licence-manager.prev
sudo cp -p /opt/enforix/bin/enfx-keytool /opt/enforix/bin/enfx-keytool.prev

# 3. Install, add the update signer (one time), restart only ENFORIX
sudo install -m 0755 -o root -g root ~/licence-manager /opt/enforix/bin/licence-manager
sudo install -m 0755 -o root -g root ~/enfx-keytool /opt/enforix/bin/enfx-keytool
sudo tee /etc/systemd/system/enforix-publish.service > /dev/null <<'UNIT'
[Unit]
Description=ENFORIX: sign the automatic update requested in Central

[Service]
Type=oneshot
ExecStart=/opt/enforix/bin/enfx-keytool publish -key /root/enforix-keys/update.key -dir /srv/enforix/updates/v1/stable -url https://updates.enforix.in/v1/stable/
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/srv/enforix/updates/v1/stable
PrivateTmp=yes
PrivateNetwork=yes
NoNewPrivileges=yes
UNIT
sudo tee /etc/systemd/system/enforix-publish.path > /dev/null <<'UNIT'
[Unit]
Description=ENFORIX: sign automatic updates published from Central

[Path]
PathExists=/srv/enforix/updates/v1/stable/publish-request.json

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload && sudo systemctl enable --now enforix-publish.path
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence enforix-publish.path
sudo journalctl -u enforix-licence -n 5 --no-pager | grep -o 'version=[0-9a-f]*'
curl -s -o /dev/null -w "Central %{http_code}\n" http://127.0.0.1:8082/login
curl -s -o /dev/null -w "Portal %{http_code}\n" http://127.0.0.1:8083/signin
```

Expected: `OK` twice, then `active` twice, `version=6bb74e5`, `Central 200`, `Portal 200`.

Then in Central → **Releases & updates**: for the next version (0.1.10) type the version, choose the MSI, add a line of "What's new" and click **Upload**: it becomes the portal download and the automatic update. The Automatic update box shows "✓ Ready". **Application log** shows the request lines; **Audit log → Verify audit trail** shows "Intact".

## Roll back (only if something is wrong)

```bash
sudo install -m 0755 -o root -g root /opt/enforix/bin/licence-manager.prev /opt/enforix/bin/licence-manager && sudo systemctl restart enforix-licence
# the update signer can stay; to remove it too:
sudo systemctl disable --now enforix-publish.path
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
