#!/bin/bash
# Remove Leakky. Keeps alerts and history unless given --delete-data.
#   sudo /usr/local/libexec/leakky/uninstall.sh [--delete-data]
# Every path is written out in full: never build one from a variable here.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [ "$(id -u)" != 0 ]; then echo "Run this with sudo." >&2; exit 1; fi

launchctl bootout system/dev.leakky.daemon 2>/dev/null
rm -f /Library/LaunchDaemons/dev.leakky.daemon.plist
[ -L /usr/local/bin/leakky ] && rm -f /usr/local/bin/leakky
rm -rf /Applications/Leakky.app
if id -u _leakky >/dev/null 2>&1; then
  dscl . -delete /Users/_leakky
  dscl . -delete /Groups/_leakky
fi

# Only if the user ticked "Also delete my alerts and history"
if [ "${1:-}" = --delete-data ]; then
  rm -rf "/Library/Application Support/Leakky"
  rm -rf /Library/Logs/Leakky
fi

pkgutil --forget dev.leakky.monitor >/dev/null 2>&1
pkgutil --forget dev.leakky.app >/dev/null 2>&1
rm -rf /usr/local/libexec/leakky   # last: this script is in here
echo "Leakky removed."
