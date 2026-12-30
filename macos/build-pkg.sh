#!/bin/bash
# Build the installer into a new temporary folder:  macos/build-pkg.sh
#
# No root, installs nothing, deletes nothing. The result is unsigned: macOS
# blocks a downloaded copy until the user allows it in System Settings →
# Privacy & Security.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
work=$(mktemp -d)
mkdir -p "$work/monitor/rules" "$work/app" "$work/parts" "$work/resources"

cargo build --release --locked --quiet -p leakky &
rust=$!
macos/build-app.sh "$work/app" >/dev/null &
swift=$!
wait "$rust"
wait "$swift"

# Each part installs into a folder of its own, so installing never changes
# the permissions of a shared one such as /Library or /Applications.
install -m 755 target/release/leakky macos/pkg/monitor/start-monitor.sh macos/pkg/monitor/uninstall.sh "$work/monitor/"
macos/sign-monitor.sh "$work/monitor/leakky"
install -m 644 launchd/dev.leakky.daemon.plist "$work/monitor/"
install -m 644 rules/actors.yaml "$work/monitor/rules/"
for f in default linux macos; do
  awk -f rules/strip-tests.awk "rules/$f.yaml" >"$work/monitor/rules/$f.yaml"
  chmod 644 "$work/monitor/rules/$f.yaml"
done
pkgbuild --quiet --root "$work/monitor" --install-location /usr/local/libexec/leakky \
  --ownership recommended --scripts macos/pkg/scripts \
  --identifier dev.leakky.monitor --version "$version" "$work/parts/monitor.pkg"

# The app bundle itself is the root, not a folder holding it: that would
# list /Applications in the package, with the wrong owner and permissions.
pkgbuild --quiet --root "$work/app/Leakky.app" --install-location /Applications/Leakky.app \
  --ownership recommended --identifier dev.leakky.app --version "$version" "$work/parts/app.pkg"

cp macos/pkg/resources/*.html LICENSE "$work/resources/"
productbuild --quiet --distribution macos/pkg/distribution.xml --package-path "$work/parts" \
  --resources "$work/resources" "$work/Leakky-$version.pkg"
echo "$work/Leakky-$version.pkg"
