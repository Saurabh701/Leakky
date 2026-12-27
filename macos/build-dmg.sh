#!/bin/bash
# Build the download into a new temporary folder:  macos/build-dmg.sh
#
# No root, installs nothing, deletes nothing. Publish only the one GitHub
# builds (.github/workflows/release.yml): a local build has your home folder's
# path inside the program.
set -euo pipefail
cd "$(dirname "$0")/.."
pkg=$(macos/build-pkg.sh)
work=$(mktemp -d)
mkdir "$work/Leakky"
cp "$pkg" "$work/Leakky/Install Leakky.pkg"
cp macos/pkg/resources/read-me-first.txt "$work/Leakky/Read me first.txt"
hdiutil create -quiet -volname Leakky -srcfolder "$work/Leakky" -format UDZO "$work/Leakky.dmg"
echo "$work/Leakky.dmg"
