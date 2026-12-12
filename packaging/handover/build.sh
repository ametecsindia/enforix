#!/bin/sh
# Builds the client handover pack: MSI + guide + helpers.
# Usage: packaging/handover/build.sh <version> <msi> <consolidator.exe> <out-dir>
# No licence file: the pack is activated with a licence key / trial code (production-signed, from the server).
set -eu
V=$1; MSI=$(realpath "$2"); CONS=$(realpath "$3"); OUT=$(realpath "$4")
HERE=$(cd "$(dirname "$0")" && pwd)
# SIGNED=1: the MSI (and every program inside it) and the consolidator must carry the Ametecs
# Authenticode signature (packaging/sign/sign.ps1); the pack is refused otherwise.
if [ "${SIGNED:-0}" = 1 ]; then
  sh "$HERE/../sign/check.sh" "$MSI" "$CONS"
  SIGNNOTE="Files are code-signed by Ametecs India Private Limited (check: right-click > Properties > Digital Signatures)."
else
  SIGNNOTE="Evaluation build: files are not yet code-signed, so Windows SmartScreen may ask \"Run anyway\"."
fi
P="$OUT/ENFORIX-Client-$V"
rm -rf "$P" && mkdir -p "$P"
cp "$MSI" "$P/ENFORIX-$V-x64.msi"
cp "$CONS" "$P/enforix-consolidator.exe"
cp "$HERE/webview2.ps1" "$P/"
sed "s/0\.1\.0/$V/g" "$HERE/../../docs/TROUBLESHOOTING.md" > "$P/TROUBLESHOOTING.md"
sed "s/0\.1\.0/$V/g" "$HERE/guide.html" > "$HERE/.guide-$V.html"
node "$HERE/render-pdf.js" "$HERE/.guide-$V.html" "$P/ENFORIX-Installation-Guide.pdf"; rm -f "$HERE/.guide-$V.html"
cp "$P/ENFORIX-Installation-Guide.pdf" "$OUT/"
sed "s/0\.1\.0/$V/g" "$HERE/AUDITOR-NOTES.md" > "$OUT/AUDITOR-NOTES.md"
cat > "$P/README.txt" <<TXT
ENFORIX by AMETECS - Client evaluation package $V   (Enforce. Protect. Comply.)
==================================================================================
Read ENFORIX-Installation-Guide.pdf first.

  ENFORIX-$V-x64.msi        installer: double-click, accept, create the ENFORIX administrator
  enforix-consolidator.exe     combines reports from several PCs (also installed with ENFORIX)
  webview2.ps1                 only if the ENFORIX window does not open on Windows 10
  SHA256SUMS.txt               file checksums

Supported: Windows 11, Windows 10 22H2, Windows 10 LTSC 2021; 64-bit; Pro, Enterprise or Education.
Starts in AUDIT mode: nothing is blocked until the ENFORIX administrator chooses Enforce.
Earlier package installed with install.ps1? Run its uninstall.ps1 first.
Licence: after installing, open Licence Management and enter the licence key or free-trial
code from Ametecs (Activate online). Downloads from portal.enforix.in start a free trial.
Silent install:  msiexec /i ENFORIX-$V-x64.msi /qn

$SIGNNOTE
Reports are technical evidence of each PC's configuration at the time shown; they are not a
certification or regulatory approval.
Ametecs India Private Limited - enforix.in - ametecsindia.com
TXT
sed -i 's/$/\r/' "$P/README.txt"
(cd "$P" && sha256sum ENFORIX-$V-x64.msi enforix-consolidator.exe webview2.ps1 ENFORIX-Installation-Guide.pdf | sed 's/$/\r/' > SHA256SUMS.txt)
(cd "$OUT" && rm -f "ENFORIX-Client-$V.zip" && zip -qr "ENFORIX-Client-$V.zip" "ENFORIX-Client-$V")
echo "wrote $OUT/ENFORIX-Client-$V.zip"
