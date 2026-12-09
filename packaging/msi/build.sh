#!/bin/sh
# Builds dist/ENFORIX-<version>-x64.msi with wixl (apt: wixl msitools).
# Usage: packaging/msi/build.sh <version> <dir with the 4 Windows exes>
set -eu
V=${1:?version, e.g. 0.1.0}; BIN=$(realpath "${2:?bin dir}")
cd "$(dirname "$0")"
rm -rf build && mkdir -p build
python3 make-assets.py
python3 txt2rtf.py EULA.txt build/EULA.rtf
# wixl's standard dialogs (Microsoft Reciprocal License), re-skinned with ENFORIX bitmaps.
cp -r /usr/share/wixl-*/ext build/ext
rm build/ext/ui/ExitDialog.wxs   # replaced by EnfxExitDlg
cp assets/dialog.bmp build/ext/ui/bitmaps/dlgbmp.bmp
cp assets/banner.bmp build/ext/ui/bitmaps/bannrbmp.bmp
OUT=../../dist/ENFORIX-$V-x64.msi
wixl -a x64 --extdir build/ext --ext ui -D Version="$V" -D Bin="$BIN" -o "$OUT" enforix.wxs ui.wxs
echo "$OUT"
