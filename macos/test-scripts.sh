#!/bin/bash
# Checks on the scripts that run as root, without running them as root.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
echo 'echo INJECTED' >"$tmp/env.sh"
for f in macos/pkg/scripts/preinstall macos/pkg/scripts/unsafe-folder macos/pkg/scripts/postinstall \
  macos/pkg/monitor/start-monitor.sh macos/pkg/monitor/uninstall.sh; do
  bash -n "$f"
  # The same first line, with a harmless body
  { head -1 "$f"; echo 'echo ran'; } >"$tmp/$(basename "$f")"
  chmod +x "$tmp/$(basename "$f")"
  got=$(BASH_ENV="$tmp/env.sh" "$tmp/$(basename "$f")")
  if [ "$got" != ran ]; then echo "FAIL  $f runs code named by BASH_ENV" >&2; exit 1; fi
  echo "ok    $f"
done

# Decoys are removed while the program and the list of them still exist
for f in macos/pkg/monitor/uninstall.sh install.sh; do
  decoys=$(grep -n 'decoys remove --all' "$f" | head -1 | cut -d: -f1)
  gone=$(grep -nE 'rm -rf ("/Library/Application|/usr/local/libexec/leakky|"\$BIN_DIR")' "$f" | head -1 | cut -d: -f1)
  if [ -z "$decoys" ] || [ -z "$gone" ] || [ "$decoys" -gt "$gone" ]; then
    echo "FAIL  $f doesn't remove decoys first" >&2; exit 1
  fi
  echo "ok    $f removes decoys first"
done

# Folders root runs from: safe ones pass, ones you can change are named
folder=macos/pkg/scripts/unsafe-folder
expect() {
  if [ "$2" != "$3" ]; then echo "FAIL  $1: got “$2”" >&2; exit 1; fi
  echo "ok    $1"
}
ln -s /usr "$tmp/link"
expect "system folders are safe" "$($folder / /usr /usr/bin "$tmp/missing")" ""
expect "a folder you own isn't" "$($folder /usr "$tmp")" "$tmp"
expect "nor is a link" "$($folder "$tmp/link")" "$tmp/link"
expect "nor is one anybody can write to" "$($folder /private/tmp)" /private/tmp
# Only the check at the start of preinstall, without the lines that stop Leakky.
# The helper isn't next to this copy, so the check can't run.
mkdir "$tmp/alone"
{ sed '/^launchctl bootout/,$d' macos/pkg/scripts/preinstall; echo 'echo "went on"'; } >"$tmp/alone/preinstall"
expect "no install when the folder check can't run" "$(bash "$tmp/alone/preinstall" 2>/dev/null || true)" ""
cp macos/pkg/scripts/unsafe-folder "$tmp/alone/"
expect "the folder check lets a safe Mac through" "$(bash "$tmp/alone/preinstall" 2>/dev/null || true)" "$(
  [ -z "$($folder)" ] && echo 'went on' || true)"
# The leakky command is only linked in a folder nobody else can change. Run just
# that part of both installers, on a folder here, without sudo.
mkdir -p "$tmp/part/macos/pkg/scripts" "$tmp/bin"
for f in macos/pkg/scripts/postinstall install.sh; do
  { echo 'set -euo pipefail; sudo() { "$@"; }; BIN=/usr/local/libexec/leakky/leakky'
    sed -n '/^# The `leakky` Terminal command/,/^fi # end of the command/p' "$f" | sed "s#/usr/local/bin#$tmp/bin#g"
  } >"$tmp/part/macos/pkg/scripts/link"
  link() { (cd "$tmp/part" && bash macos/pkg/scripts/link); }
  cp macos/pkg/scripts/unsafe-folder "$tmp/part/macos/pkg/scripts/"
  ln -sfn /old "$tmp/bin/leakky"
  case $(link) in *"no short command"*) ;; *) echo "FAIL  $f doesn't say why there's no command" >&2; exit 1 ;; esac
  expect "$f: no command in a folder you can change" "$(ls "$tmp/bin")" ""
  printf '#!/bin/bash\n' >"$tmp/part/macos/pkg/scripts/unsafe-folder" # as if it were safe
  link
  expect "$f: the command in a safe one" "$(readlink "$tmp/bin/leakky")" /usr/local/libexec/leakky/leakky
  rm "$tmp/bin/leakky"
  echo mine >"$tmp/bin/leakky"
  link
  expect "$f: another program's command is kept" "$(cat "$tmp/bin/leakky")" mine
  rm "$tmp/bin/leakky"
done
# install.sh cleans up its own files when a step fails
got=$(TMPDIR="$tmp/part" bash -c "set -e; $(sed -n '/^work=/,/^trap /p' install.sh)
  touch \"\$signed\"; echo \"\$work\"; false" || true)
expect "install.sh's temporary folder is gone after a failure" "$([ -n "$got" ] && ls -d "$got" 2>/dev/null || true)" ""
if [ -z "$got" ]; then echo "FAIL  the clean-up test didn't run" >&2; exit 1; fi
# Other programs can't load their code into the monitor once it's signed
cat >"$tmp/in.c" <<'C'
#include <stdio.h>
__attribute__((constructor)) static void in(void) { puts("INJECTED"); }
C
echo 'int main(void) { return 0; }' >"$tmp/main.c"
cc -dynamiclib -o "$tmp/in.dylib" "$tmp/in.c"
cc -o "$tmp/monitor" "$tmp/main.c"
expect "unsigned, code can be loaded into it" "$(DYLD_INSERT_LIBRARIES="$tmp/in.dylib" "$tmp/monitor")" INJECTED
macos/sign-monitor.sh "$tmp/monitor"
expect "it's signed with the hardened runtime" \
  "$(codesign -dv "$tmp/monitor" 2>&1 | grep -c 'flags=.*runtime')" 1
got=$(DYLD_INSERT_LIBRARIES="$tmp/in.dylib" "$tmp/monitor")
sip=$(csrutil status)
if [ -n "$got" ] && [[ "$sip" == *disabled* ]]; then
  # macOS only enforces this with System Integrity Protection on.
  echo "skip  signed, it can't: this is macOS $(sw_vers -productVersion) and $sip"
else
  expect "signed, it can't (macOS $(sw_vers -productVersion), $sip)" "$got" ""
fi
if macos/sign-monitor.sh "$tmp/missing" 2>/dev/null; then echo "FAIL  a failed signing isn't noticed" >&2; exit 1; fi
echo "ok    a failed signing is noticed"
if for f in default linux macos; do awk -f rules/strip-tests.awk "rules/$f.yaml"; done | grep -q 'event:'; then
  echo "FAIL  attack examples are left in the shipped rules" >&2; exit 1
fi
echo "ok    shipped rules have no attack examples"
