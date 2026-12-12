#!/bin/sh
# Checks Authenticode signatures from Linux (osslsigncode): every given .exe/.msi, and every .exe
# inside a given .msi, must be signed by a certificate whose subject contains $SIGNER (default
# Ametecs), be unmodified since signing, and carry a timestamp. Chain trust is checked on Windows by
# sign.ps1 (signtool verify /pa); this is the release-side guard that nothing unsigned ships.
# Usage: packaging/sign/check.sh <file>...      (NO_TIMESTAMP_OK=1 only for local self-signed tests)
set -eu
SIGNER=${SIGNER:-Ametecs}
command -v osslsigncode >/dev/null && command -v msiextract >/dev/null || { echo "needs: apt install osslsigncode msitools" >&2; exit 2; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
bad=0
one() {
  out=$(osslsigncode verify -in "$1" 2>&1 || true)
  why=
  echo "$out" | grep -qi "mismatch" && why="changed after signing"
  [ -z "$why" ] && { echo "$out" | grep -q "Signer #0" || why="not signed"; }
  [ -z "$why" ] && { echo "$out" | grep -A1 "Signer #0" | grep -q "Subject:.*$SIGNER" || why="signed, but not by $SIGNER"; }
  [ -z "$why" ] && [ -z "${NO_TIMESTAMP_OK:-}" ] && echo "$out" | grep -q "Timestamp is not available" && why="no timestamp"
  if [ -n "$why" ]; then echo "NOT OK  $2: $why"; bad=$((bad+1)); else echo "OK      $2"; fi
}
for f in "$@"; do
  one "$f" "$(basename "$f")"
  case "$f" in *.msi)
    d="$tmp/$(basename "$f")"; mkdir -p "$d"; msiextract -C "$d" "$f" >/dev/null
    for x in $(find "$d" -name '*.exe' -o -name '*.dll'); do one "$x" "$(basename "$f") > $(basename "$x")"; done ;;
  esac
done
[ $bad -eq 0 ] || { echo "$bad file(s) not properly signed" >&2; exit 1; }
