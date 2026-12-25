#!/bin/bash
# Build Leakky.app into a folder:  macos/build-app.sh OUT_DIR [--test]
#
# Needs only Apple's Command Line Tools, no root. Never deletes or replaces
# anything: it stops if OUT_DIR already has a Leakky.app.
# --test builds the self-checking version that macos/test.sh runs; never
# ship that one.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:?usage: macos/build-app.sh OUT_DIR [--test]}
app=$out/Leakky.app
if [ -e "$app" ]; then echo "$app already exists; choose another folder" >&2; exit 1; fi

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
plist=$app/Contents/Info.plist
cp "$root/macos/app/Info.plist" "$plist"
plutil -replace CFBundleShortVersionString -string "$version" "$plist"
plutil -replace CFBundleVersion -string "$version" "$plist"

if [ "${2:-}" = --test ]; then
  flags=(-D DEV)
  plutil -replace CFBundleIdentifier -string dev.leakky.app.test "$plist"
else
  flags=(-O)
  icons=$(mktemp -d)/Leakky.iconset
  swift "$root/macos/icon.swift" "$icons"
  iconutil -c icns -o "$app/Contents/Resources/Leakky.icns" "$icons"
fi
swiftc "${flags[@]}" -swift-version 5 -target arm64-apple-macosx13.0 \
  -o "$app/Contents/MacOS/Leakky" "$root"/macos/app/*.swift
# Ad-hoc: not an identity, only what Apple silicon needs to run it at all.
codesign --force --options runtime --sign - "$app"
echo "$app"
