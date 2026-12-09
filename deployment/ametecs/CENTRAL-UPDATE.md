# Update the Licence Manager to the full Central Admin (build 0d0b080)

Only the ENFORIX service (`enforix-licence`) restarts, for about two seconds. No other service on the server is touched.
Database changes are additive (new columns, one widened check), so the old binary still runs if you roll back.

Run as `gulab`:

```bash
# 1. Download the new binary (paste your GitHub token when asked) and check it
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && curl -fL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o licence-manager "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/licence-manager?ref=claude/project-thread-ty72z8"; unset T
echo "a7d76620763a3788c71346d510eecad64ced14dc4e2e54ce38542beaba1839df  licence-manager" | sha256sum -c -
# must print: licence-manager: OK

# 2. Back up the database and keep the current binary
sudo install -d -m 0700 /var/backups/enforix
sudo -u postgres pg_dump -Fc enforix | sudo tee /var/backups/enforix/before-central-0d0b080.dump > /dev/null
sudo cp -p /opt/enforix/bin/licence-manager /opt/enforix/bin/licence-manager.prev

# 3. Install and restart only ENFORIX
sudo install -m 0755 -o root -g root ~/licence-manager /opt/enforix/bin/licence-manager
sudo systemctl restart enforix-licence
sleep 3; systemctl is-active enforix-licence
sudo journalctl -u enforix-licence -n 5 --no-pager | grep -o '"version":"[^"]*"'
curl -s -o /dev/null -w "Central %{http_code}\n" http://127.0.0.1:8082/login
```

Expected: `active`, `"version":"0d0b080"`, `Central 200`. Then sign in at https://central.enforix.in and open **Settings & system**: every line should be grey except anything you still have to set (for example the supplier GSTIN).

## Roll back (only if something is wrong)

```bash
sudo cp -p /opt/enforix/bin/licence-manager.prev /opt/enforix/bin/licence-manager && sudo systemctl restart enforix-licence
```
