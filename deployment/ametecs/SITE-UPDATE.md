# enforix.in site update: new landing page and policy pages

Site build: commit `282a07c8138b5432bc7e1157a8529cf0c1fedaa0`. Run these on the server as `gulab`. Only the files of the enforix.in site change. nginx and every other app are untouched, and nothing is restarted.

## 1. Back up the current site

```bash
sudo tar -czf ~/enforix_site-backup-$(date +%Y%m%d-%H%M).tar.gz -C /var/www/ametecs_apps enforix_site && ls -lh ~/enforix_site-backup-*.tar.gz
```

Expected: one line showing the backup file and its size.

## 2. Download the new files (paste your GitHub token when asked)

```bash
rm -rf ~/enforix_site_new && mkdir -p ~/enforix_site_new/assets && cd ~/enforix_site_new && read -rsp "Paste GitHub token, press Enter: " T && echo && for f in index.html privacy-policy.html terms.html refund-policy.html subscription-billing-policy.html shipping-delivery-policy.html contact.html assets/legal.css; do curl -fsSL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" -o "$f" "https://api.github.com/repos/ametecsindia/enforix/contents/deployment/ametecs/site/$f?ref=282a07c8138b5432bc7e1157a8529cf0c1fedaa0" && echo "ok $f" || echo "FAILED $f"; done; unset T
```

Then check the files:

```bash
cd ~/enforix_site_new && sha256sum -c <<'SUMS'
d6147cd765238daed76be7a73cf9113264580f78d5e17a92d7296796e13f548e  index.html
36d30218e67d91fc4ba64d7399f90db7a0e13280e28a1e9313433e848923bb3b  privacy-policy.html
8681761b08e5fe4cee70c14ce443e6962715476ef846fe8cacf8dc57129a3931  terms.html
b5fa7cf55b1142de98110985cfa19779b06d6346cb4d56f90b45176d4887a3c5  refund-policy.html
e4811e857a0ed5b26cb9d0e6eeaf7b7dfc869689db0a65b024a1244b02d96480  subscription-billing-policy.html
4484ba843f9341edcc44092fcf29a3fb6c012bc0db150b4bf92a2e9a5f787126  shipping-delivery-policy.html
06f58c4e15d65131823ef62d29a662c477b926c81f97bdc438fc4293de72df87  contact.html
942b9e0bce7773efa9b3cd54a30c762e30beda1a87a274aff25ac49cb0765b39  assets/legal.css
SUMS
```

Expected: 8 lines ending in `OK`. Stop here if any line says `FAILED`.

## 3. Put the new files live

```bash
sudo cp -r ~/enforix_site_new/. /var/www/ametecs_apps/enforix_site/ && sudo chown -R www-data:www-data /var/www/ametecs_apps/enforix_site && ls /var/www/ametecs_apps/enforix_site /var/www/ametecs_apps/enforix_site/assets
```

Expected: the list shows the 7 `.html` files, and `assets` shows `brochure.pdf`, `legal.css`, `logo.png` and `shield.png` (the logo and brochure already on the server are kept).

## 4. Check

```bash
for p in "" privacy-policy.html terms.html refund-policy.html subscription-billing-policy.html shipping-delivery-policy.html contact.html assets/legal.css assets/shield.png; do curl -s -o /dev/null -w "%{http_code} /$p\n" "https://enforix.in/$p"; done
```

Expected: `200` on every line. Then open https://enforix.in in a browser and press Ctrl+F5.

## Undo

```bash
ls ~/enforix_site-backup-*.tar.gz
sudo tar -xzf ~/enforix_site-backup-YYYYMMDD-HHMM.tar.gz -C /var/www/ametecs_apps
```

Use the file name shown by the first line. The old `index.html` comes back. The new policy pages stay on disk but nothing links to them.
