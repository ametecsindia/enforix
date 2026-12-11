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
OUT=../../dist/ENFORIX-$V-x64${PREVIEW:+-preview}.msi
wixl -a x64 --extdir build/ext --ext ui -D Version="$V" -D Bin="$BIN" -D Preview="${PREVIEW:-0}" -o "$OUT" enforix.wxs ui.wxs
# wixl has no Password attribute: set msidbControlAttributesPasswordInput (0x200000) so typed passwords show as dots.
msibuild "$OUT" -q "UPDATE \`Control\` SET \`Attributes\` = 2097155 WHERE \`Dialog_\` = 'EnfxAdminDlg' AND (\`Control\` = 'Pw' OR \`Control\` = 'Pw2')"
# A failed ENFORIX step (refused removal, or setup) shows this instead of Windows' generic error 1722.
msibuild "$OUT" -q "INSERT INTO \`Error\` (\`Error\`, \`Message\`) VALUES (1722, 'ENFORIX step [2] did not finish, so nothing was changed. If you are removing ENFORIX: it needs the ENFORIX administrator password or the recovery key: start the removal again and enter them when asked. For a silent removal add UNINSTALLKEY=<recovery key>.')"
echo "$OUT"
