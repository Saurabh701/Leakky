#!/bin/bash -p
# -p: ignore BASH_ENV and functions from the environment, so another program
# can't slip its own code in to run as root.
# Start Leakky's background monitor, now and at every boot. Needs root.
# Used by the installer and by the app's "Start Leakky" button.
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
install -d -o root -g wheel -m 700 /Library/Logs/Leakky
install -o root -g wheel -m 644 /usr/local/libexec/leakky/dev.leakky.daemon.plist \
  /Library/LaunchDaemons/dev.leakky.daemon.plist
launchctl enable system/dev.leakky.daemon
if launchctl print system/dev.leakky.daemon >/dev/null 2>&1; then
  launchctl kickstart system/dev.leakky.daemon
  exit 0
fi
for wait in 1 2 3 4 5; do   # macOS may still be finishing the last stop
  launchctl bootstrap system /Library/LaunchDaemons/dev.leakky.daemon.plist && exit 0
  sleep "$wait"
done
exit 1
