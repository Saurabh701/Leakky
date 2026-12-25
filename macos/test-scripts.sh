#!/bin/bash
# Checks on the scripts that run as root, without running them as root.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
echo 'echo INJECTED' >"$tmp/env.sh"
for f in macos/pkg/scripts/preinstall macos/pkg/scripts/postinstall \
  macos/pkg/monitor/start-monitor.sh macos/pkg/monitor/uninstall.sh; do
  bash -n "$f"
  # The same first line, with a harmless body
  { head -1 "$f"; echo 'echo ran'; } >"$tmp/$(basename "$f")"
  chmod +x "$tmp/$(basename "$f")"
  got=$(BASH_ENV="$tmp/env.sh" "$tmp/$(basename "$f")")
  if [ "$got" != ran ]; then echo "FAIL  $f runs code named by BASH_ENV" >&2; exit 1; fi
  echo "ok    $f"
done
