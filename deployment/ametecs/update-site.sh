#!/bin/bash
# Update enforix.in from GitHub. Usage: bash update-site.sh <commit-sha>
# Needs a GitHub token (Contents: read). Backs up the live site first. Touches only the site folder; nginx is not reloaded.
set -euo pipefail
REF=${1:?give the commit sha}
LIVE=/var/www/ametecs_apps/enforix_site
API=https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs
[ -n "${T:-}" ] || { read -rsp "Paste GitHub token, press Enter: " T; echo; }
get(){ curl -fsSL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o "$2" "$API/$1?ref=$REF"; }
NEW=$(mktemp -d ~/enforix_site_new.XXXX)
get site.sha256 "$NEW/site.sha256"
for f in $(awk '{print $2}' "$NEW/site.sha256"); do mkdir -p "$NEW/site/$(dirname "$f")"; get "site/$f" "$NEW/site/$f"; echo "downloaded $f"; done
unset T
(cd "$NEW/site" && sha256sum -c --quiet ../site.sha256) && echo "All files verified."
B=~/enforix_site-backup-$(date +%Y%m%d-%H%M%S).tar.gz
sudo tar -czf "$B" -C "$(dirname "$LIVE")" "$(basename "$LIVE")" && echo "Backup: $B"
sudo cp -r "$NEW/site/." "$LIVE/" && sudo chown -R www-data:www-data "$LIVE"
for f in "" $(awk '{print $2}' "$NEW/site.sha256"); do curl -s -o /dev/null -w "%{http_code} /$f\n" "https://enforix.in/$f"; done
echo "Done. To undo: sudo tar -xzf $B -C $(dirname "$LIVE")"
