# shellcheck shell=bash
# Sourced by the shell tests: sets T to a new directory of our own, or ends the test before it has done anything.
#
# mktemp can fail (disk full, no TMPDIR) and then prints nothing. In the bash of macOS, cd "" succeeds and stays where it is,
# so an unchecked T would be the directory with the sources, and tidying up would delete it. Therefore: nothing is used
# unchecked, and only a directory below a temporary directory that carries our mark is ever deleted.
MARK="pocket-relay test $$"

in_temp() { # DIRECTORY, resolved: is it really below a temporary directory?
  local root r
  for root in "${TMPDIR:-}" /tmp "$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)"; do
    [ -n "$root" ] || continue
    r=$(cd "$root" 2>/dev/null && pwd -P) || continue
    if [ -z "$r" ] || [ "$r" = / ]; then continue; fi
    case "$1" in "$r"/?*) return 0 ;; esac
  done
  return 1
}

is_ours() { [ -n "${T:-}" ] && [ -d "$T" ] && [ ! -L "$T" ] && in_temp "$T" && [ "$(cat "$T/.pocket-relay-test" 2>/dev/null)" = "$MARK" ]; }

remove_tmp() {
  if [ "${KEEP:-}" = yes ]; then echo "Kept: $T"; return 0; fi
  if ! is_ours; then echo "FAIL  not deleted, this is not a directory of this test: ${T:-}"; return 1; fi
  rm -rf "$T"
  if [ -e "$T" ]; then echo "FAIL  files are left: $T"; return 1; fi
}

end_test() { local code=$?; remove_tmp || code=1; exit "$code"; }   # for trap ... EXIT: a test that cannot tidy up has failed

no_tmp() { echo "FAIL  no temporary directory of our own ($1). Nothing was done."; exit 1; }
T=$(mktemp -d) || no_tmp "mktemp failed"
[ -n "$T" ] && [ -d "$T" ] || no_tmp "mktemp named none"
T=$(cd "$T" && pwd -P) && [ -n "$T" ] || no_tmp "it cannot be entered"
in_temp "$T" || no_tmp "it is somewhere else"
[ -z "$(ls -A "$T")" ] || no_tmp "it is not empty"
echo "$MARK" > "$T/.pocket-relay-test" || no_tmp "it cannot be written"
is_ours || no_tmp "it cannot be written"

# Programs that stand in for real ones. Without them the real launchctl or systemctl would run, so a missing one ends the test.
stub() { if ! { echo '#!/bin/bash' && cat; } > "$T/bin/$1" || ! chmod 755 "$T/bin/$1"; then echo "FAIL  cannot write the stand-in for $1"; exit 1; fi; }
need_stubs() { local c; for c; do [ -s "$T/bin/$c" ] && [ -x "$T/bin/$c" ] || { echo "FAIL  the stand-in for $c is missing. Nothing was started."; exit 1; }; done; }
