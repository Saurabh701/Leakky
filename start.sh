#!/bin/bash
# Start Leakky and its dashboard with one command (foreground; Ctrl-C stops it).
#
#   ./start.sh                 build, install root-owned copies, run, open the dashboard
#   ./start.sh --no-open       same, without opening the browser
#   ./start.sh --sample-raw    any `leakky run` flag works
#
# Data lives in /Library/Application Support/Leakky (root-only); this
# terminal's log is mirrored to ./live/run.log.
# Your terminal needs Full Disk Access (System Settings → Privacy & Security).
# For always-on use without giving your terminal that access, use ./install.sh.
set -euo pipefail
cd "$(dirname "$0")"

LABEL=dev.leakky.daemon
DATA="/Library/Application Support/Leakky"

# Check first: installing files under a running Leakky sets off its
# "own files changed" alert.
if sudo launchctl print "system/$LABEL" >/dev/null 2>&1; then
  echo "Leakky is already running in the background (installed with ./install.sh)."
  echo "Open the dashboard with: sudo leakky ui   (update it with ./install.sh)"
  exit 0
fi
if pgrep -qf "leakky/leakky run"; then
  echo "Leakky is already running in another terminal. Stop it there first (Ctrl-C)."
  exit 1
fi

./install.sh --files

mkdir -p live
echo "Starting Leakky…"
sudo NO_COLOR=1 RUST_LOG="${RUST_LOG:-info,leakky=debug}" \
  /usr/local/libexec/leakky/leakky run --rules "$DATA/rules" "$@" 2>&1 \
  | (trap '' INT; exec tee live/run.log)   # tee ignores Ctrl-C, so shutdown lines are logged
