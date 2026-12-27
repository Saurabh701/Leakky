#!/bin/bash
# Checks on the scripts that run as root, without running them as root.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
echo 'echo INJECTED' >"$tmp/env.sh"
for f in macos/pkg/scripts/preinstall macos/pkg/scripts/unsafe-folder macos/pkg/scripts/postinstall \
  macos/pkg/monitor/start-monitor.sh macos/pkg/monitor/uninstall.sh; do
  bash -n "$f"
  # The same first line, with a harmless body
  { head -1 "$f"; echo 'echo ran'; } >"$tmp/$(basename "$f")"
  chmod +x "$tmp/$(basename "$f")"
  got=$(BASH_ENV="$tmp/env.sh" "$tmp/$(basename "$f")")
  if [ "$got" != ran ]; then echo "FAIL  $f runs code named by BASH_ENV" >&2; exit 1; fi
  echo "ok    $f"
done

# Decoys are removed while the program and the list of them still exist
for f in macos/pkg/monitor/uninstall.sh install.sh; do
  decoys=$(grep -n 'decoys remove --all' "$f" | head -1 | cut -d: -f1)
  gone=$(grep -nE 'rm -rf ("/Library/Application|/usr/local/libexec/leakky|"\$BIN_DIR")' "$f" | head -1 | cut -d: -f1)
  if [ -z "$decoys" ] || [ -z "$gone" ] || [ "$decoys" -gt "$gone" ]; then
    echo "FAIL  $f doesn't remove decoys first" >&2; exit 1
  fi
  echo "ok    $f removes decoys first"
done

# Folders root runs from: safe ones pass, ones you can change are named
folder=macos/pkg/scripts/unsafe-folder
expect() {
  if [ "$2" != "$3" ]; then echo "FAIL  $1: got “$2”" >&2; exit 1; fi
  echo "ok    $1"
}
ln -s /usr "$tmp/link"
expect "system folders are safe" "$($folder / /usr /usr/bin "$tmp/missing")" ""
expect "a folder you own isn't" "$($folder /usr "$tmp")" "$tmp"
expect "nor is a link" "$($folder "$tmp/link")" "$tmp/link"
expect "nor is one anybody can write to" "$($folder /private/tmp)" /private/tmp
if awk -f rules/strip-tests.awk rules/default.yaml | grep -q 'event:'; then
  echo "FAIL  attack examples are left in the shipped rules" >&2; exit 1
fi
echo "ok    shipped rules have no attack examples"
