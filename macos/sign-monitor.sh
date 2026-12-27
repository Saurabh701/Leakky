#!/bin/bash
# Sign the monitor program:  macos/sign-monitor.sh FILE
#
# The hardened runtime makes macOS refuse to load anyone else's code into it
# (DYLD_INSERT_LIBRARIES). The monitor has Full Disk Access, so a program that
# got inside it could borrow that. No certificate is needed ("-").
set -euo pipefail
codesign --force --options runtime --identifier leakky --sign - "$1" 2>/dev/null
