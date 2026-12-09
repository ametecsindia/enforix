# Updating enforix.in from GitHub

The whole site lives in `deployment/ametecs/site/`. `site.sha256` lists every file with its checksum, and `update-site.sh` downloads them from GitHub with your token, checks them, backs up the live site, copies the new files in and checks every page returns 200. It changes only `/var/www/ametecs_apps/enforix_site`; nginx is not reloaded or restarted.

Run on the server as `gulab`, giving the commit sha of the site version to install:

```bash
cd ~ && read -rsp "Paste GitHub token, press Enter: " T && echo && curl -fsSL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o update-site.sh "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/update-site.sh?ref=SHA" && unset T && bash update-site.sh SHA
```

It asks for the token a second time for the site files. Expected: `downloaded …` per file, `All files verified.`, a `Backup:` line, `200` on every page line, and an undo command at the end.

After any change to the site, regenerate the list: `(cd deployment/ametecs/site && sha256sum $(find . -type f | sort | sed 's|^\./||')) > deployment/ametecs/site.sha256`.
