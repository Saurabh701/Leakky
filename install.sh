#!/bin/bash
# Install Leakky as root-owned files, and optionally as an always-on service.
#
#   ./install.sh              build, install, and run in the background at every boot
#   ./install.sh --files      build and install the files only (./start.sh uses this)
#   ./install.sh --uninstall  stop the service and remove the program (keeps your data)
#
# Why root-owned copies: Leakky runs as root. If root ran the binary in
# target/ or read rules/ from this checkout, anything running as you (a bad
# npm postinstall, a rogue extension) could edit them and get root, or
# quietly switch detection off.
set -euo pipefail
cd "$(dirname "$0")"

BIN_DIR=/usr/local/libexec/leakky
BIN=$BIN_DIR/leakky
DATA="/Library/Application Support/Leakky"
LOGS=/Library/Logs/Leakky
LABEL=dev.leakky.daemon
PLIST=/Library/LaunchDaemons/$LABEL.plist
mode=${1:-service}

DASH_USER=_leakky

service_loaded() { sudo launchctl print "system/$LABEL" >/dev/null 2>&1; }

# The dashboard (a web server) runs as this unprivileged account, never as
# root: it can read Leakky's database and nothing else.
ensure_dash_user() {
  if id -u "$DASH_USER" >/dev/null 2>&1; then return; fi
  local n=""
  for i in $(seq 250 400); do
    if ! dscl . -search /Users UniqueID "$i" | grep -q . && \
       ! dscl . -search /Groups PrimaryGroupID "$i" | grep -q .; then n=$i; break; fi
  done
  if [ -z "$n" ]; then echo "No free system id for $DASH_USER"; exit 1; fi
  echo "Creating the hidden, password-less $DASH_USER account (uid $n) the dashboard runs as…"
  sudo dscl . -create "/Groups/$DASH_USER"
  sudo dscl . -create "/Groups/$DASH_USER" PrimaryGroupID "$n"
  sudo dscl . -create "/Groups/$DASH_USER" RealName "Leakky dashboard"
  sudo dscl . -create "/Groups/$DASH_USER" Password '*'
  sudo dscl . -create "/Users/$DASH_USER"
  sudo dscl . -create "/Users/$DASH_USER" UniqueID "$n"
  sudo dscl . -create "/Users/$DASH_USER" PrimaryGroupID "$n"
  sudo dscl . -create "/Users/$DASH_USER" UserShell /usr/bin/false
  sudo dscl . -create "/Users/$DASH_USER" NFSHomeDirectory /var/empty
  sudo dscl . -create "/Users/$DASH_USER" RealName "Leakky dashboard"
  sudo dscl . -create "/Users/$DASH_USER" Password '*'
  sudo dscl . -create "/Users/$DASH_USER" IsHidden 1
}

if [ "$(id -u)" = 0 ]; then
  echo "Run this as yourself, not with sudo (it asks for your password when needed)."
  exit 1
fi

if [ "$mode" = --uninstall ]; then
  if service_loaded; then sudo launchctl bootout "system/$LABEL" || true; fi
  # Fake secrets you planted: deleted unless changed since.
  if sudo test -e "$DATA/decoys.json"; then
    sudo "$BIN" decoys remove --all || \
      echo "Some decoys (fake secret files) are still there. They do nothing and are safe to delete."
  fi
  sudo rm -f "$PLIST" /usr/local/bin/leakky
  sudo rm -rf "$BIN_DIR"
  # The Mac app and its records, if Leakky came from the .pkg installer.
  sudo rm -rf /Applications/Leakky.app
  sudo pkgutil --forget dev.leakky.monitor >/dev/null 2>&1 || true
  sudo pkgutil --forget dev.leakky.app >/dev/null 2>&1 || true
  if id -u "$DASH_USER" >/dev/null 2>&1; then
    sudo dscl . -delete "/Users/$DASH_USER" || true
    sudo dscl . -delete "/Groups/$DASH_USER" || true
  fi
  echo "Leakky removed. Your data is still in $DATA"
  echo "  delete it with: sudo rm -rf \"$DATA\" $LOGS"
  echo "  and remove leakky from System Settings → Privacy & Security → Full Disk Access."
  exit 0
fi

# Could another program swap what root is about to run?
if ! bad=$(macos/pkg/scripts/unsafe-folder); then
  echo "Not installed: couldn't check who can change Leakky's folders" >&2
  exit 1
fi
if [ -n "$bad" ]; then
  echo "Not installed: programs other than root can change $bad, so one could replace Leakky and get root."
  echo "To fix it: sudo chown root:wheel $bad && sudo chmod go-w $bad"
  exit 1
fi

[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
echo "Building…"
# --locked: build exactly the dependency versions in Cargo.lock (reviewed),
# never whatever is newest today.
cargo build --release --locked --quiet -p leakky

# Stop the background service before touching its files: Leakky alerts
# (LK-SELF-001) when its own files change while it runs.
if [ "$mode" != --files ] && service_loaded; then
  echo "Stopping the running Leakky service to update it…"
  sudo launchctl bootout "system/$LABEL" || true
  sleep 1
fi

# One-time upgrade from the project's previous name (LeakGuard): stop and
# remove the old install, and move its data (alerts, mutes, history,
# baselines) over. The new daemon renames old rule ids in the database.
OLD_BIN_DIR=/usr/local/libexec/leakguard
OLD_DATA="/Library/Application Support/LeakGuard"
OLD_LOGS=/Library/Logs/LeakGuard
OLD_LABEL=dev.leakguard.daemon
OLD_USER=_leakguard
migrate_old_name() {
  if pgrep -qf "leakguard run"; then
    echo "The old LeakGuard is still running. Stop it first (Ctrl-C in its terminal), then run this again."
    exit 1
  fi
  if sudo launchctl print "system/$OLD_LABEL" >/dev/null 2>&1; then
    sudo launchctl bootout "system/$OLD_LABEL" || true
  fi
  sudo rm -f "/Library/LaunchDaemons/$OLD_LABEL.plist"
  if sudo test -d "$OLD_DATA" && ! sudo test -e "$DATA"; then
    echo "Moving your data from $OLD_DATA to ${DATA}…"
    sudo mv "$OLD_DATA" "$DATA"
  fi
  # The database file kept its old name inside the moved folder.
  if sudo test -f "$DATA/leakguard.db" && ! sudo test -e "$DATA/leakky.db"; then
    echo "Renaming your database to leakky.db…"
    for sfx in "" -wal -shm; do
      if sudo test -f "$DATA/leakguard.db$sfx"; then sudo mv "$DATA/leakguard.db$sfx" "$DATA/leakky.db$sfx"; fi
    done
  fi
  if sudo test -d "$OLD_LOGS" && ! sudo test -e "$LOGS"; then
    sudo mv "$OLD_LOGS" "$LOGS"
  fi
  if [ -L /usr/local/bin/leakguard ]; then sudo rm -f /usr/local/bin/leakguard; fi
  if [ -e "$OLD_BIN_DIR" ]; then sudo rm -rf "$OLD_BIN_DIR"; fi
  if id -u "$OLD_USER" >/dev/null 2>&1; then
    echo "Removing the old $OLD_USER account…"
    sudo dscl . -delete "/Users/$OLD_USER" || true
    sudo dscl . -delete "/Groups/$OLD_USER" || true
  fi
}
migrate_old_name

echo "Installing root-owned copies (sudo may ask for your password)…"
[ -d /usr/local/libexec ] || sudo install -d -o root -g wheel -m 755 /usr/local/libexec
sudo install -d -o root -g wheel -m 755 "$BIN_DIR"
# Only replace the binary when it changed: macOS ties the Full Disk Access
# grant to this exact build, so every new build needs it switched on again.
work=$(mktemp -d)
signed=$work/leakky
# Also when a step fails. Only the files made here, then the empty folder.
trap 'rm -f "$work/leakky" "$work/rules.yaml"; rmdir "$work"' EXIT
install -m 755 target/release/leakky "$signed"
macos/sign-monitor.sh "$signed"
if ! sudo cmp -s "$signed" "$BIN"; then
  sudo install -o root -g wheel -m 755 "$signed" "$BIN.new"
  sudo mv -f "$BIN.new" "$BIN"
  BIN_CHANGED=1
fi
# The `leakky` Terminal command, unless something else has that name. Not in a
# folder other programs can change (some old Homebrew setups): people run it
# with sudo, so a swapped link would get root. Keep in step with postinstall.
if ! bad=$(macos/pkg/scripts/unsafe-folder /usr/local/bin) || [ -n "$bad" ]; then
  if [ -L /usr/local/bin/leakky ]; then sudo rm -f /usr/local/bin/leakky; fi
  echo "Other programs can change /usr/local/bin, so there is no short command. Use: sudo $BIN"
elif [ -L /usr/local/bin/leakky ] || [ ! -e /usr/local/bin/leakky ]; then
  [ -d /usr/local/bin ] || sudo install -d -o root -g wheel -m 755 /usr/local/bin
  sudo ln -sfn "$BIN" /usr/local/bin/leakky
fi # end of the command

ensure_dash_user
# root:_leakky 0750: the dashboard may enter to read the database; every
# other file in here stays root-only (0600).
sudo install -d -o root -g "$DASH_USER" -m 750 "$DATA"
sudo install -d -o root -g wheel -m 755 "$DATA/rules"
# Without the rules' tests: they hold examples of attacks (see the script).
for f in rules/*.yaml; do
  awk -f rules/strip-tests.awk "$f" >"$work/rules.yaml"
  sudo install -o root -g wheel -m 644 "$work/rules.yaml" "$DATA/rules/$(basename "$f")"
done
# Rule files deleted from the checkout go away from the install too.
for f in $(sudo find "$DATA/rules" -maxdepth 1 -name '*.yaml' -exec basename {} \;); do
  [ -f "rules/$f" ] || sudo rm -f "$DATA/rules/$f"
done

# One-time move of data recorded by older versions of start.sh (./live/).
if [ -f live/leakky.db ] && ! sudo test -f "$DATA/leakky.db"; then
  if pgrep -qf "leakky run"; then
    echo "Leakky is still running. Stop it first (Ctrl-C in its terminal), then run this again."
    exit 1
  fi
  echo "Moving your existing Leakky data from ./live to ${DATA}…"
  for f in leakky.db leakky.db-wal leakky.db-shm persist-snapshot.json inventory-snapshot.json; do
    if [ -f "live/$f" ] && [ ! -L "live/$f" ]; then
      sudo install -o root -g wheel -m 600 "live/$f" "$DATA/$f"
    fi
  done
  sudo rm -f live/leakky.db live/leakky.db-wal live/leakky.db-shm \
    live/persist-snapshot.json live/inventory-snapshot.json live/ui.token live/leakky.lock
fi

[ "$mode" = --files ] && exit 0

# --- always-on service -------------------------------------------------------
sudo install -d -o root -g wheel -m 700 "$LOGS"
sudo install -o root -g wheel -m 644 launchd/$LABEL.plist "$PLIST"

if [ -n "${BIN_CHANGED:-}" ] || ! sudo test -f "$DATA/.fda-ok"; then
  cat <<MSG

One manual step: give Leakky itself Full Disk Access (it needs it to see file activity).
  1. System Settings → Privacy & Security → Full Disk Access opens now.
  2. Click +, press Cmd-Shift-G, paste  $BIN  and click Open.
  3. Make sure the leakky switch is on.
(After any rebuild that changes the program, switch it off and on again.)
Once that's done you can remove Full Disk Access from your terminal app.

MSG
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" || true
  read -r -p "Press Enter when leakky is switched on… " _
fi

sudo rm -f "$LOGS/leakky.log"
sudo launchctl bootstrap system "$PLIST"
echo "Starting…"
sleep 6
if sudo grep -qi "not.permitted" "$LOGS/leakky.log" 2>/dev/null; then
  sudo rm -f "$DATA/.fda-ok"
  echo "eslogger was refused: Full Disk Access isn't on for $BIN yet. Turn it on, then run ./install.sh again."
  exit 1
fi
sudo touch "$DATA/.fda-ok"
echo "Leakky is running in the background and starts at every boot."
echo "  Dashboard: sudo $BIN ui     (sign-in lasts 7 days, or until a restart)"
echo "  Log:       sudo tail -f $LOGS/leakky.log"
echo "  Stop:      ./install.sh --uninstall"
sudo "$BIN" ui || echo "(the dashboard needs a few more seconds; run: sudo $BIN ui)"
