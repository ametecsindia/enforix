# Portal "Forgot password": server checks (run as `gulab`)

Checked from outside on 10 Dec 2026: https://portal.enforix.in/forgot and /reset load and accept the form, so nginx is not blocking them. If no e-mail arrives, the cause is the e-mail send or the address used. These commands only read; nothing restarts.

```bash
# 1. Mail errors logged by ENFORIX in the last 2 days (535 = wrong app password, timeout = port 587 blocked)
sudo journalctl -u enforix-licence --since "2 days ago" --no-pager | grep -iE 'smtp|mail|535|534|auth|tls' | tail -20

# 2. Is the SMTP password file configured and non-empty? (prints names only, never the password)
{ systemctl cat enforix-licence; sudo cat /etc/enforix/enforix.env 2>/dev/null; } | grep -c 'ENFX_SMTP_PASSWORD_FILE='
sudo test -s /etc/enforix/smtp.password && echo "smtp.password present"

# 3. Can the server reach Gmail's mail server?
timeout 8 bash -c '</dev/tcp/smtp.gmail.com/587' && echo "smtp.gmail.com:587 reachable"

# 4. Does the address you tried have a portal account? (Central staff addresses are not portal accounts)
read -rp "E-mail you tried: " M; sudo -u postgres psql enforix -Atc "SELECT email, verified, disabled FROM portal_users WHERE email=lower('$M')"

# 5. nginx: is the forgot/reset change in, and does the config test pass?
grep -c 'forgot|reset' /etc/nginx/sites-available/portal.enforix.in
grep -c 'location = /releases/upload' /etc/nginx/sites-available/central.enforix.in
sudo nginx -t
```

Expected: step 1 empty (or shows the real error), `1` or more + `smtp.password present`, `reachable`, one line `address|t|f` in step 4, then `1`, `1`, `test is successful`.

## If step 5 shows `2` for releases/upload (nginx -t fails with "duplicate location")

Removes the first of the two identical blocks, tests, and reloads (graceful; other sites keep running):

```bash
sudo cp -p /etc/nginx/sites-available/central.enforix.in ~/central.enforix.in.bak3
sudo perl -0pi -e 's/    location = \/releases\/upload \{\n.*?\n    \}\n//s' /etc/nginx/sites-available/central.enforix.in
grep -c 'location = /releases/upload' /etc/nginx/sites-available/central.enforix.in
sudo nginx -t && sudo systemctl reload nginx
```

Expected `1`, then `test is successful`. If not: `sudo cp -p ~/central.enforix.in.bak3 /etc/nginx/sites-available/central.enforix.in && sudo nginx -t`.

## If step 1 shows `535` (Google rejected the app password)

Make a new app password for do-notreply@enforix.in in Google (Account → Security → App passwords), then paste it without it showing on screen (the file keeps its owner and permissions):

```bash
read -rsp "Paste new app password, press Enter: " P && echo && printf '%s' "$P" | tr -d ' ' | sudo tee /etc/enforix/smtp.password >/dev/null; unset P
sudo systemctl restart enforix-licence && sleep 3 && systemctl is-active enforix-licence
```
