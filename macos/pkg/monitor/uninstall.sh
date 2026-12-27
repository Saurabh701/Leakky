#!/bin/bash -p
# -p: ignore BASH_ENV and functions from the environment, so another program
# can't slip its own code in to run as root.
# Remove Leakky. Keeps alerts and history unless given --delete-data.
#   sudo /usr/local/libexec/leakky/uninstall.sh [--delete-data]
# Every path is written out in full: never build one from a variable here.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [ "$(id -u)" != 0 ]; then echo "Run this with sudo." >&2; exit 1; fi

launchctl bootout system/dev.leakky.daemon 2>/dev/null
rm -f /Library/LaunchDaemons/dev.leakky.daemon.plist
# Fake secrets the user planted: deleted unless changed since. Before the
# program and the list of them go.
if [ -e "/Library/Application Support/Leakky/decoys.json" ]; then
  /usr/local/libexec/leakky/leakky decoys remove --all || \
    echo "Some decoys (fake secret files) are still there. They do nothing and are safe to delete." >&2
fi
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

# Say so if anything is still there, instead of claiming success.
left=""
for f in /Library/LaunchDaemons/dev.leakky.daemon.plist /Applications/Leakky.app \
  /usr/local/libexec/leakky; do
  [ -e "$f" ] && left="$left $f"
done
id -u _leakky >/dev/null 2>&1 && left="$left the-_leakky-account"
if [ "${1:-}" = --delete-data ]; then
  [ -e "/Library/Application Support/Leakky" ] && left="$left your-alerts-and-history"
  [ -e /Library/Logs/Leakky ] && left="$left /Library/Logs/Leakky"
fi
for _ in 1 2 3 4 5 6 7 8 9 10; do
  pgrep -u root -f '^/usr/local/libexec/leakky/leakky run' >/dev/null || break
  sleep 0.5
done
pgrep -u root -f '^/usr/local/libexec/leakky/leakky run' >/dev/null && left="$left the-running-monitor"
if [ -n "$left" ]; then echo "Couldn't remove everything. Still there:$left" >&2; exit 1; fi
echo "Leakky removed."
