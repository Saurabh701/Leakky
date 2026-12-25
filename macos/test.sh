#!/bin/bash
# Check the Mac app against a dashboard with bundled scenarios.
#
#   cargo build -p leakky && macos/test.sh [SHOTS_DIR]
#
# No root, installs nothing. Works in a new temporary folder, which macOS
# clears by itself.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
shots=${1:-$tmp}
mkdir -p "$shots"

macos/build-app.sh "$tmp" --test >/dev/null
target/debug/leakky --rules rules replay fixtures/sample.ndjson --db "$tmp/ui.db" >/dev/null 2>&1
port=$((20000 + RANDOM % 20000))
target/debug/leakky --rules rules ui --serve --no-open --db "$tmp/ui.db" --port "$port" >"$tmp/link" 2>/dev/null &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for _ in $(seq 40); do [ -s "$tmp/link" ] && break; sleep 0.25; done
BASH_ENV=/dev/null "$tmp/Leakky.app/Contents/MacOS/Leakky" "$(tail -1 "$tmp/link")" "$shots"
