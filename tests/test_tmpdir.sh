#!/bin/bash
# What the shell tests do when there is no temporary directory: nothing at all. Works on a copy that may be lost.
# shellcheck disable=SC2319,SC2181,SC2016  # $? of a condition is exactly what is meant here, and the inner test expands its own variables
set -u
SRC="$(cd "$(dirname "$0")/.." && pwd)"; n=0; failed=0
# shellcheck source=/dev/null
. "$(dirname "$0")/tmpdir.sh" || exit 1   # sets T
trap end_test EXIT
ok() { n=$((n + 1)); if [ "$2" = 0 ]; then echo " ok   $1"; else echo "FAIL  $1"; failed=$((failed + 1)); fi; }
mkdir "$T/bin" "$T/copy" "$T/home" || exit 1
cp -R "$SRC/tests" "$SRC/server" "$SRC/client" "$T/copy/" && [ -s "$T/copy/tests/tmpdir.sh" ] || exit 1
stub uname <<< 'echo Darwin'   # so that the macOS test does not skip itself elsewhere
sums() { (cd "$T/copy" && find . -type f -exec cksum {} + | sort); }
before=$(sums)

# Every test runs inside the copy, with a mktemp that misbehaves. Should it delete something after all, it is the copy.
for how in "fails:exit 1" "prints nothing:exit 0" "names a missing directory:echo '$T/missing'" "names the sources:echo '$T/copy'"; do
  stub mktemp <<< "${how#*:}"; need_stubs mktemp uname
  for name in test_install test_install_run test_macos_client; do
    (cd "$T/copy" && HOME="$T/home" PATH="$T/bin:$PATH" /bin/bash "tests/$name.sh") > "$T/out" 2>&1; rc=$?
    [ "$rc" != 0 ] && grep -q "Nothing was done" "$T/out" && [ "$(wc -l < "$T/out")" -eq 1 ] && [ "$(sums)" = "$before" ]
    ok "$name, mktemp ${how%%:*}: stops at once, sources untouched" $?
  done
done

# The macOS client: without the stand-in for launchctl, or with the real name of the job, it is never started.
# KEEP=yes leaves the directory of the inner test, so that one can see what it did: a started client leaves a home and a log.
M="$T/copy/tests/test_macos_client.sh"
inner() { # NAME: runs the changed copy in $T/NAME
  stub mktemp <<< "mkdir '$T/$1' && echo '$T/$1'"; need_stubs mktemp uname
  (cd "$T/copy" && KEEP=yes HOME="$T/home" PATH="$T/bin:$PATH" /bin/bash tests/test_macos_client.sh) > "$T/out" 2>&1; rc=$?
  [ "$rc" != 0 ] && grep -q "Nothing was started" "$T/out" && ! grep -q '^ ok' "$T/out" && [ -d "$T/$1" ] &&
    [ -z "$(find "$T/$1" "$T/home" \( -name log -o -name home -o -name LaunchAgents \) ! -path "$T/home" -print)" ]
}
cp "$M" "$T/whole" || exit 1
sed 's|^need_stubs osascript|rm -f "$T/bin/launchctl"; &|' "$T/whole" > "$M"; cmp -s "$M" "$T/whole" && exit 1
inner no-launchctl && grep -q "stand-in for launchctl" "$T/out"; ok "macOS client: no stand-in for launchctl, never started" $?
cp "$T/whole" "$M"; stub sed <<< 'exec cat "${@: -1}"'; need_stubs sed
inner real-name && grep -q "real name of the job" "$T/out"; ok "macOS client: the real name is still there, never started" $?
rm -f "$T/bin/sed"

# The last line of defence, in a shell of its own: what is not ours is not deleted
O="$T/out"
guard() { T=$1 remove_tmp > "$O" 2>&1; }
guard "$T/copy"; [ $? != 0 ] && [ -s "$T/copy/tests/tmpdir.sh" ]; ok "a directory without our mark is not deleted" $?
mkdir "$T/other"; echo "pocket-relay test 1" > "$T/other/.pocket-relay-test"; guard "$T/other"; [ $? != 0 ] && [ -d "$T/other" ]; ok "nor one with the mark of another run" $?
guard ""; ok "nor an empty name" $((! $?))
in_temp /usr/share; ok "a system directory is not a temporary one" $((! $?))
in_temp "$(cd /tmp && pwd -P)"; ok "nor is /tmp itself ours" $((! $?))
mkdir "$T/mine"; echo "$MARK" > "$T/mine/.pocket-relay-test"; guard "$T/mine"; [ $? = 0 ] && [ ! -e "$T/mine" ]; ok "our own one is deleted" $?
expected=20   # a fixed number, so that a check that no longer runs is noticed
echo "$((n - failed)) of $n passed"; [ "$n" = "$expected" ] || { echo "FAIL  $expected checks expected"; exit 1; }; exit "$((failed > 0))"
