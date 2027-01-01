#!/bin/bash
# The macOS client without windows, launchd, Orca, network or your home directory: everything around it is a stand-in.
# shellcheck disable=SC2319,SC2181,SC2016,SC2329  # stand-ins expand their own variables; $? of a condition is exactly what is meant here
[ "$(uname)" = Darwin ] || { echo "SKIPPED: macOS only"; exit 0; }
C="${POCKET_RELAY_SOURCE:-$(cd "$(dirname "$0")/.." && pwd)}/client/macos"; n=0; failed=0
ORIGINAL=$(cd "$C" && pwd) && [ -n "$ORIGINAL" ] || exit 1
# shellcheck source=/dev/null
. "$(dirname "$0")/tmpdir.sh" || exit 1   # sets T
mkdir "$T/bin" || exit 1
# Everything started here works in $T. That is how leftovers are found, without looking at other programs.
cd "$T" || exit 1
mine() { /usr/sbin/lsof -a -u "$(id -u)" -d cwd -Fpn 2>/dev/null | awk -v t="$T" '/^p/ {p = substr($0, 2)} /^n/ {n = substr($0, 2); if (n == t || index(n, t "/") == 1) print p}'; }
tidy() {   # also after a failure or Ctrl-C. KEEP=yes leaves the files for a closer look, never the processes.
  local code=$? p i; trap - EXIT; cd /
  is_ours || { echo "FAIL  not tidied up, this is not a directory of this test: $T"; exit 1; }
  for p in $(mine); do kill -KILL "$p" 2>/dev/null; done
  for ((i = 0; i < 30; i++)); do [ -n "$(mine)" ] || break; /bin/sleep 0.1; done
  if [ -n "$(mine)" ]; then echo "FAIL  processes are left: $(mine | tr '\n' ' ')"; code=1; fi
  remove_tmp || code=1
  exit "$code"
}
trap tidy EXIT; trap 'exit 130' INT TERM HUP
# The tests never run the program itself but a copy whose job has an invented name. Whatever goes wrong, and whichever launchctl
# is called: a tunnel that is set up on this Mac has another name. The same for Orca: the copy does not know where the real one is.
# Nothing is started before that is certain.
NAME="org.example.pocket-relay-test-$$" C="$T/client"
cp -R "$ORIGINAL" "$C" || exit 1
for f in pocket-relay Info.plist; do sed -e "s/local\.pocket-relay/$NAME/g" -e "s|\"/Applications/Orca\.app|\"$T/no-Orca.app|g" "$ORIGINAL/$f" > "$C/$f"; done
if grep -rq 'local\.pocket-relay' "$C" || ! grep -q "LABEL=$NAME\$" "$C/pocket-relay" || ! cmp -s "$ORIGINAL/filter.pl" "$C/filter.pl"; then
  echo "FAIL  the copy of the client still has the real name of the job. Nothing was started."; exit 1
fi
if grep -rqE '(^|[^E])/Applications/' "$C" || ! grep -qF "\"$T/no-Orca.app/" "$C/pocket-relay"; then   # $HOME/Applications is in $T as well
  echo "FAIL  the copy of the client still knows the real Orca. Nothing was started."; exit 1
fi
# The client gets /usr/bin and $T/bin, but not /bin: that is where the real launchctl is. What it needs from there is linked.
if [ -e /usr/bin/launchctl ] && [ "$(uname -s)" = Darwin ]; then echo "FAIL  launchctl is in /usr/bin as well. Nothing was started."; exit 1; fi
for f in cat cp mkdir mv rm; do ln -s "/bin/$f" "$T/bin/$f" || exit 1; done
CA="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI$(printf 'A%.0s' {1..43})"
REQUEST=request$(printf 'r%.0s' {1..15}) SECRET=secret$(printf 's%.0s' {1..37})
ADDRESS="wss://relay.example.org/r/secret$(printf 'x%.0s' {1..37})"
ok() { n=$((n + 1)); if [ "$2" = 0 ]; then echo " ok   $1"; else echo "FAIL  $1"; failed=$((failed + 1)); fi; }

stub osascript <<'S'
shift 3; echo "window $1 | $2 | $3" >> "$W/log"                 # after: -l JavaScript dialog.js
if [ "$1" = qr ]; then cat > "$W/qr"; exec sleep "${QR_OPEN:-60}"; fi
if [ -s "$W/buttons" ]; then head -1 "$W/buttons"; sed -i '' 1d "$W/buttons"; fi | tr '~' '\n'
S
stub orca <<'S'
case "$1" in status) [ -f "$W/orca-off" ] || echo "runtimeReachable: true"; echo "pid: 1" ;;
  pair) echo "pair $5" >> "$W/log"; [ "$5" = 127.0.0.1 ] && [ -e "$W/stubborn" ] || echo '{"url":"orca://pair?code=invented"}' ;; esac
S
stub launchctl <<'S'
# Remembers the job as it was when it was loaded; the file may change afterwards. The state is what the filter would write.
s="$HOME/Library/Application Support/pocket-relay/filter.state"; [ "$1" = print ] || echo "launchctl $1" >> "$W/log"
case "$1" in
  bootstrap) [ ! -f "$W/no-start" ] || exit 5; cp "$3" "$W/up"; p=$(plutil -extract ProgramArguments.2 raw -o - "$3"); if grep -q filter.pl "$3"; then echo "4711 $p 0 0" > "$s"; fi ;;
  bootout) [ -f "$W/stuck" ] || rm -f "$W/up" ;;
  print) [ -f "$W/up" ] || exit 113; printf '\tstate = running\n\tpid = 4711\n'; cat "$W/up" ;;
esac
S
stub pgrep <<'S'
[ "$*" = "-P 4711 -x ssh" ] && grep -q filter.pl "$W/up" 2>/dev/null && echo 4712
S
stub plutil <<'S'
[ "$1" = -lint ] && [ -f "$W/no-lint" ] && exit 1; exec /usr/bin/plutil "$@"
S
stub lsof <<'S'
[[ "$*" == *"-p 1 "* ]] && { echo header; [ -f "$W/orca-deaf" ] && exit; echo "Orca 1 u 1 IPv4 0 0 TCP *:6771 (LISTEN)"; echo "Orca 1 u 2 IPv4 0 0 TCP 127.0.0.1:$(cat "$W/orca-port" 2>/dev/null || echo 6770) (LISTEN)"; exit; }
ssh=4712; grep -q filter.pl "$W/up" || ssh=4711   # only ssh has the line to the gateway, never the filter
[[ "$*" == *"-p $ssh "*TCP:443* ]] && [ ! -f "$W/refused" ] && echo connection
S
stub ps <<< 'case "$*" in *pid=*) [ -f "$W/up" ] || [ -f "$W/ghost" ] && echo "$4" ;; *) echo "   01:07" ;; esac'
stub open <<< 'echo "open $1" >> "$W/log"'
stub scutil <<< 'echo "Eve\"s Mac"'
stub sleep <<< 'if [ "$1" -gt 2 ]; then exec /bin/sleep "$1"; else exec /bin/sleep "0.$1"; fi'
stub curl <<S
for url; do :; done; echo "curl \$url" >> "\$W/log"
[ -f "\$W/offline" ] && exit 7
case "\$url" in
  */a/client-config) printf 'GATEWAY=relay.example.org\nHOST_CA=$CA\nPROFILE=%s\n' "\$(cat "\$W/profile" 2>/dev/null || echo orca)" ;;
  */a/health) printf ok ;;
  */a/new) cat > "\$W/new"; if [ -f "\$W/gitlab" ]; then l='"https://relay.example.org/a/k/$REQUEST"'; else l=null; fi
    printf '{"request":"%s","secret":"%s","link":%s}' "\$(cat "\$W/request" 2>/dev/null || echo $REQUEST)" "\$(cat "\$W/secret" 2>/dev/null || echo $SECRET)" "\$l" ;;
  */a/finish) cat > "\$W/finish"; if grep -q '"code":"GOOD"' "\$W/finish"; then
      if grep -q '"new_address":true' "\$W/finish"; then a="\"\$(cat "\$W/address" 2>/dev/null || echo "$ADDRESS")\""; else a=null; fi; printf '{"port":%s,"address":%s}' "\$(cat "\$W/port" 2>/dev/null || echo 20105)" "\$a"
    else printf '{"error":"wrong code"}'; fi ;;
  */a/leave) cat > "\$W/leave"; printf '{"removed":1}' ;;
esac
S

need_stubs osascript orca launchctl pgrep plutil lsof ps open scutil sleep curl cat cp mkdir mv rm
world() { W="$T/$1"; export W; mkdir -p "$W/home"; : > "$W/log"; D="$W/home/Library/Application Support/pocket-relay"; }
client() { HOME="$W/home" ORCA_CLI_COMMAND="$T/bin/orca" PATH="$T/bin:/usr/bin" QR_S="${QR_S:-30}" START_S=3 /bin/bash "$C/pocket-relay" "$@" 2>&1; }
says() { local out; out=$(cat); [[ "$out" == *"$1"* ]]; }   # reads to the end; grep -q would close the pipe early
saved() { cat "$D/$1" 2>/dev/null; }
last() { [ "$(tail -1 "$W/log")" = "$1" ]; }
enrolled() { client setup relay.example.org >/dev/null; QR_OPEN=0 client on <<< GOOD >/dev/null; : > "$W/log"; }

world first
client on > "$W/out"; [ $? = 1 ] && grep -q "setup DOMAIN" "$W/out"; ok "without a gateway it says what to do" $?
client setup 'evil.example/x"' >/dev/null; [ $? = 1 ] && [ ! -e "$D/gateway" ]; ok "strange gateway name refused" $?
client setup relay.example.org | says "Host CA: SHA256:"; ok "setup shows the fingerprint of the CA" $?
[ "$(saved known_hosts)" = "@cert-authority relay.example.org $CA" ]; ok "the CA is trusted for this gateway only" $?
client setup other.example.org | says "Another gateway"; ok "a second gateway is refused" $?
printf 'WRONG\nGOOD\n' | QR_OPEN=0 client on > "$W/out"; ok "on: enrols after one wrong code" $?
[ "$(saved port)" = 20105 ] && [ "$(saved address)" = "$ADDRESS" ]; ok "port and address are saved" $?
[ "$(stat -f %Lp "$D/address")" = 600 ] && [ "$(stat -f %Lp "$D/id_ed25519")" = 600 ]; ok "secrets are private" $?
plutil -extract name raw -o - "$W/new" >/dev/null; ok "computer name with a quote still gives valid JSON" $?
P="$W/home/Library/LaunchAgents/$NAME.plist"; args=$(plutil -extract ProgramArguments json -o - "$P")
[[ "$args" == *"127.0.0.1:20105:127.0.0.1:{FILTER}"* && "$args" == '["\/usr\/bin\/perl",'*'filter.pl","6770",'*'"--","\/usr\/bin\/ssh"'* && "$args" != *127.0.0.1:677* ]]; ok "the tunnel leads to the filter, the filter to the port Orca really uses" $?
cmp -s "$C/filter.pl" "$D/filter.pl" && /usr/bin/perl -c "$D/filter.pl" 2>/dev/null; ok "the filter is installed next to the settings and can be read by perl" $?
# The whole list, word for word: an option that is missing, added or changed has to be noticed
words() { local i=0 a; while a=$(plutil -extract "ProgramArguments.$i" raw -o - "$1" 2>/dev/null); do printf '%s\n' "$a"; i=$((i + 1)); done; }
ssh_words() { printf '%s\n' /usr/bin/ssh -F none -N -T -p 443 -i "$D/id_ed25519" -o IdentitiesOnly=yes -o IdentityAgent=none -o ForwardAgent=no -o ForwardX11=no \
  -o PermitLocalCommand=no -o UpdateHostKeys=no -o BatchMode=yes -o StrictHostKeyChecking=yes -o HostKeyAlias=relay.example.org -o "UserKnownHostsFile=\"$D/known_hosts\"" \
  -o GlobalKnownHostsFile=/dev/null -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ConnectTimeout=10 -R "127.0.0.1:20105:127.0.0.1:$1" relay-tunnel@relay.example.org; }
[ "$(words "$P")" = "$(printf '%s\n' /usr/bin/perl "$D/filter.pl" 6770 "$D/filter.state" --; ssh_words '{FILTER}')" ]; ok "the job is exactly: filter, then ssh with these options" $?
[[ "$args" == *StrictHostKeyChecking=yes* && "$args" == *HostKeyAlias=relay.example.org* && "$args" == *UpdateHostKeys=no* ]]; ok "the tunnel checks the gateway" $?
! grep -rq secret "$P" "$W/out"; ok "the secret address is not in the job or the output" $?
[ "$(cat "$W/qr")" = "orca://pair?code=invented" ] && last "pair 127.0.0.1"; ok "pairing code shown, then replaced" $?
client status | says "Tunnel:   connected"; ok "status: connected" $?
echo "old message" > "$D/tunnel.log"; client status | says "Tunnel:   connected"; ok "an old error message does not mean: disconnected" $?
printf 'bad \033]0;x\007\302\233 end\n' > "$D/tunnel.log"; touch "$W/refused"; client status > "$W/out"; rm "$W/refused"
grep -q "last message: bad ]0;x end" "$W/out" && ! LC_ALL=C grep -q "[^ -~]" "$W/out"; ok "a message in the log cannot control the terminal" $?
client off >/dev/null; [ ! -e "$P" ] && [ ! -e "$W/up" ]; ok "off: tunnel ended, not started at login" $?
: > "$W/log"; client on </dev/null | says "Connected" && ! grep -q "a/new" "$W/log" && ! grep -q "window qr" "$W/log"; ok "on again: no new enrolment, no new code" $?
touch "$W/refused"; { sleep 2; rm "$W/refused"; } & client on <<< GOOD >/dev/null; wait
[[ "$(cat "$W/finish")" == *'"new_address":false'* ]] && [ "$(saved address)" = "$ADDRESS" ]; ok "enrolment over: renewed, the address stays" $?
client remove >/dev/null; [ -z "$(ls -A "$D")" ] && grep -q '"address":"wss://' "$W/leave"; ok "remove: signed off at the gateway, nothing left here" $?

for bad in "wss://evil.example.org/r/${ADDRESS##*/}" "wss://relay.example.org/r/short" "$ADDRESS;x" "ws${ADDRESS#wss}"; do
  world "bad${#bad}"; client setup relay.example.org >/dev/null; echo "$bad" > "$W/address"
  QR_OPEN=0 client on <<< GOOD >/dev/null; [ $? != 0 ] && [ ! -e "$D/address" ] && ! grep -q "^pair" "$W/log"; ok "strange address from the gateway is not used: ${bad:0:34}" $?
done
world tampered; enrolled; echo "wss://evil.example.org/r/${ADDRESS##*/}" > "$D/address"; client pair >/dev/null
[ $? != 0 ] && ! grep -q "evil" "$W/log"; ok "an address changed on disk does not reach Orca" $?

for case in expired:4:60:0 paired:30:60:1 closed:30:1:0; do
  IFS=: read -r name limit opened phone <<< "$case"; world "$name"; enrolled
  if [ "$phone" = 1 ]; then { sleep 2; echo "4711 6770 1 0" > "$D/filter.state"; } & fi
  QR_S=$limit QR_OPEN=$opened client phone > "$W/out"; wait
  case "$name" in
    expired) grep -q "The code has expired" "$W/out" ;; paired) grep -q "Your phone is connected" "$W/out" ;; closed) [ ! -s "$W/out" ] ;;
  esac && last "pair 127.0.0.1"; ok "pairing window, $name: code is worthless afterwards" $?
done

world alien; enrolled; { sleep 2; echo "999 6770 1 0" > "$D/filter.state"; } & QR_S=40 client phone > "$W/out"; wait
grep -q "The code has expired" "$W/out"; ok "a number from another process does not count as a phone" $?

# ---- The filter: nothing leads past it
P2=Library/LaunchAgents/$NAME.plist
direct() { sed 's/filter\.pl/nothing/g' "$W/home/$P2" > "$W/direct"; }   # a job from before the filter, ssh leads straight to Orca
for case in on phone new-address app; do
  world "old-$case"; enrolled; direct; cp "$W/direct" "$W/up"; cp "$W/direct" "$W/home/$P2"; touch "$W/orca-off"; client "$case" </dev/null >/dev/null
  [ ! -e "$W/up" ] && [ ! -e "$W/home/$P2" ]; ok "old tunnel without filter, Orca closed: \"$case\" ends it first" $?
done
world old-loaded; enrolled; direct; cp "$W/direct" "$W/up"; client status > "$W/out"; grep -q "without the filter" "$W/out" && ! grep -q "connected" "$W/out"; ok "old job loaded, new file: status says so" $?
client phone >/dev/null; [ ! -e "$W/up" ] && ! grep -q "^pair" "$W/log"; ok "old job loaded, new file: ended, no pairing code" $?
client on </dev/null >/dev/null; grep -q filter.pl "$W/up"; ok "afterwards \"on\" starts it with the filter" $?
world old-login; enrolled; direct; cp "$W/direct" "$W/home/$P2"; client phone >/dev/null; [ ! -e "$W/up" ] && [ ! -e "$W/home/$P2" ]; ok "new job loaded, old file: would come back at login, removed" $?
world old-stuck; enrolled; direct; cp "$W/direct" "$W/up"; touch "$W/stuck"; client on </dev/null > "$W/out"; [ $? != 0 ] && grep -q "could not be ended" "$W/out" && ! grep -q bootstrap "$W/log"; ok "old tunnel cannot be ended: says so, starts nothing" $?

world lint; enrolled; cp "$W/home/$P2" "$W/before"; touch "$W/no-lint"; echo 6775 > "$W/orca-port"; client on </dev/null > "$W/out"
[ $? != 0 ] && cmp -s "$W/before" "$W/home/$P2" && ! grep -q -e bootout -e curl "$W/log"; ok "broken job file: the old one stays, no new enrolment" $?
world nostart; enrolled; touch "$W/no-start"; client on </dev/null > "$W/out"; [ $? != 0 ] && grep -q "did not start" "$W/out" && ! grep -q curl "$W/log"; ok "launchd refuses: error, no new enrolment" $?
world full; enrolled; echo 20106 > "$W/port"; echo "${ADDRESS%x}y" > "$W/address"; mkdir "$D/.new.address"; client new-address <<< GOOD > "$W/out"; r=$?
[ "$r" != 0 ] && [ "$(saved port)" = 20105 ] && [ "$(saved address)" = "$ADDRESS" ] && grep -q "Could not save" "$W/out"; ok "cannot save: error, port and address stay complete" $?

for case in stuck ghost; do
  world "off-$case"; enrolled; touch "$W/$case"; client off > "$W/out"; [ $? != 0 ] && grep -q "still running" "$W/out" && ! grep -q Disconnected "$W/out" && [ ! -e "$W/home/$P2" ]
  ok "off, $case: does not claim to be disconnected, does not come back at login" $?
done
world off-closed; enrolled; touch "$W/orca-off"; client off | says Disconnected && [ ! -e "$W/up" ] && [ ! -e "$D/filter.state" ]; ok "off: works while Orca is closed" $?

world moved; enrolled; echo 6769 > "$W/orca-port"; client status | says "leads to port 6770, but Orca uses another"; ok "Orca moved to another port: status says so" $?
QR_OPEN=0 client phone >/dev/null; grep -q '<string>6769</string>' "$W/up" && last "pair 127.0.0.1"; ok "Orca moved: \"phone\" restarts the tunnel first" $?
echo 6768 > "$W/orca-port"; echo Close > "$W/buttons"; client app </dev/null >/dev/null; grep -q '<string>6768</string>' "$W/up" && last "window ask | This Mac is connected | Your phone reaches it through relay.example.org."; ok "Orca moved: the app restarts the tunnel first" $?
world deaf; enrolled; touch "$W/orca-deaf"; client on </dev/null | says "accepts no connections" && [ -e "$W/up" ]; ok "port of Orca unknown: no guess" $?
world refused-app; enrolled; echo "4711 6770 0 1" > "$D/filter.state"; client status | says "version is not supported yet"; ok "an unsupported app was refused: status says so" $?

for bad in port:20100 port:30000 port:6768 'port:"20105;x"' request:short secret:short 'request:rrrrrrrrrrrrrrrrrrrrr\"' ; do
  world "strange${#bad}${bad:0:9}"; client setup relay.example.org >/dev/null; printf '%s\n' "${bad#*:}" > "$W/${bad%%:*}"
  QR_OPEN=0 client on <<< GOOD > "$W/out"; [ $? != 0 ] && grep -q strange "$W/out" && [ ! -e "$D/port" ] && [ ! -e "$W/up" ]; ok "strange answer from the gateway is not used: $bad" $?
done
world port-on-disk; enrolled; echo "1:127.0.0.1:22 -R 2" > "$D/port"; client on </dev/null > "$W/out"; [ $? != 0 ] && grep -q "damaged" "$W/out" && ! grep -q bootstrap "$W/log"; ok "a port changed on disk does not reach ssh" $?

world stubborn; enrolled; touch "$W/stubborn"; QR_OPEN=1 client phone > "$W/out" 2>&1; r=$?
[ "$r" != 0 ] && grep -q "did not confirm" "$W/out"; ok "Orca does not replace the code: error instead of reassurance" $?

world windows; touch "$W/gitlab"
printf 'Continue~relay.example.org\nYes\nConnect\nContinue~GOOD\n' > "$W/buttons"; QR_OPEN=0 client app </dev/null >/dev/null
grep -q "open https://relay.example.org/a/k/$REQUEST" "$W/log" && [ "$(saved port)" = 20105 ] && last "pair 127.0.0.1"; ok "app: set up, sign in, connect, pair" $?
echo Disconnect > "$W/buttons"; touch "$W/refused"; client app >/dev/null; [ ! -e "$W/up" ] && [ ! -e "$W/home/Library/LaunchAgents/$NAME.plist" ]; ok "app: can disconnect even without a connection" $?
rm "$W/refused"; echo Connect > "$W/buttons"; touch "$W/orca-off"; client app >/dev/null; last "window ask | That did not work | Orca is not running. Open it first, then try again."; ok "app: understandable if Orca is not running" $?
rm "$W/orca-off"; touch "$W/offline" "$W/refused"; echo Connect > "$W/buttons"; client app >/dev/null; last "window ask | That did not work | The gateway does not answer. Are you online?"; ok "app: understandable without network" $?

# ---- The gateway must not decide whether there is a filter
world profile-gateway; echo websocket > "$W/profile"; client setup relay.example.org > "$W/out"; [ $? != 0 ] && [ ! -e "$D/gateway" ] && grep -q "without the filter" "$W/out"; ok "the gateway asks for websocket, nobody here chose it: refused" $?
printf 'Continue~relay.example.org\nYes\nConnect\n' > "$W/buttons"; client app </dev/null >/dev/null; [ ! -e "$D/gateway" ] && [ ! -e "$W/up" ]; ok "the same in the app: refused" $?
echo orca > "$W/profile"; client setup relay.example.org websocket >/dev/null; [ $? != 0 ] && [ ! -e "$D/gateway" ]; ok "chosen here, but the gateway checks for Orca: refused" $?
for bad in evil ORCA 'orca websocket' ''; do echo "$bad" > "$W/profile"; client setup relay.example.org > "$W/out"; [ $? != 0 ] && [ ! -e "$D/gateway" ]; ok "unknown profile from the gateway is not used: \"$bad\"" $?; done
echo orca > "$W/profile"; client setup relay.example.org evil >/dev/null; [ $? != 0 ] && [ ! -e "$D/gateway" ]; ok "unknown profile chosen here: refused" $?
client setup relay.example.org >/dev/null; [ "$(saved profile)" = orca ]; ok "without a choice it is Orca, with the filter" $?
echo evil > "$D/profile"; QR_OPEN=0 client on <<< GOOD >/dev/null; grep -q filter.pl "$W/up"; ok "a damaged profile on disk means: with the filter" $?

world ports; echo websocket > "$W/profile"; client setup relay.example.org websocket >/dev/null
for p in 6768 6770 6799; do client port $p > "$W/out"; [ $? != 0 ] && [ ! -e "$D/local-port" ] && grep -q "Orca" "$W/out"; ok "websocket: port $p belongs to Orca, refused" $?; done
echo 54001 > "$W/orca-port"; client port 54001 >/dev/null; [ $? != 0 ] && [ ! -e "$D/local-port" ]; ok "websocket: the port Orca really uses is refused, wherever it is" $?
client port 6767 >/dev/null && client port 6800 >/dev/null; ok "websocket: the ports next to it are free to use" $?
for p in 6770 54001; do echo $p > "$D/local-port"; : > "$W/log"; client on <<< GOOD > "$W/out"; [ $? != 0 ] && grep -q "Orca" "$W/out" && ! grep -q bootstrap "$W/log"; ok "websocket: port $p written to disk does not reach ssh" $?; done
rm "$W/orca-port"; echo 3773 > "$D/local-port"; QR_OPEN=0 client on <<< GOOD >/dev/null; [ -e "$W/up" ]; a=$?; echo 3773 > "$W/orca-port"; client status > "$W/out"
[ $a = 0 ] && grep -q "without the filter" "$W/out" && ! grep -q "connected" "$W/out"; ok "websocket: Orca took over the port of a running tunnel, status says so" $?
client on </dev/null >/dev/null; [ $? != 0 ] && [ ! -e "$W/up" ] && [ ! -e "$W/home/$P2" ]; ok "websocket: and \"on\" ends that tunnel" $?

# What counts is where the job leads, not the port that is saved now
for case in loaded:up:6770 login:home/$P2:6770 unclear:up:nowhere; do
  IFS=: read -r name file to <<< "$case"; world "hidden-$name"; echo websocket > "$W/profile"; client setup relay.example.org websocket >/dev/null; client port 3773 >/dev/null; QR_OPEN=0 client on <<< GOOD >/dev/null
  sed -i '' "s/127.0.0.1:3773/127.0.0.1:$to/" "$W/$file"; client port 3774 >/dev/null; client status > "$W/out"; grep -q "without the filter" "$W/out" && ! grep -q "connected" "$W/out"; ok "websocket, $name: \"port\" does not hide a tunnel to Orca, status says so" $?
  QR_OPEN=0 client phone >/dev/null; [ $? != 0 ] && [ ! -e "$W/up" ] && [ ! -e "$W/home/$P2" ]; ok "websocket, $name: \"phone\" ends it" $?
done

world other; echo websocket > "$W/profile"; client setup relay.example.org websocket >/dev/null
client on </dev/null | says "port N"; ok "websocket: asks for the port of the tool" $?
client port 70000 >/dev/null; [ $? = 1 ]; ok "websocket: impossible port refused" $?
client port 3773 >/dev/null; QR_OPEN=0 client on <<< GOOD >/dev/null
grep -q "127.0.0.1:20105:127.0.0.1:3773" "$W/home/Library/LaunchAgents/$NAME.plist" && [ "$(cat "$W/qr")" = "$ADDRESS" ] && ! grep -q "^pair" "$W/log"
ok "websocket: leads to that port, shows the address, leaves Orca alone" $?
[ "$(words "$W/home/$P2")" = "$(ssh_words 3773)" ]; ok "websocket: the job is exactly ssh with these options" $?
client status | says "Tunnel:   connected" && ! grep -q filter.pl "$W/up" && [ ! -e "$D/filter.pl" ]; ok "websocket: no filter, that is for Orca only" $?

app=$("$ORIGINAL/build-app.sh" "$T/build"); [ -x "$app/Contents/MacOS/start" ] && cmp -s "$ORIGINAL/pocket-relay" "$app/Contents/Resources/pocket-relay" && cmp -s "$ORIGINAL/filter.pl" "$app/Contents/Resources/filter.pl"; ok "the app can be built" $?
DIALOG_IMAGE="$T/code.png" /usr/bin/osascript -l JavaScript "$C/dialog.js" code Title Text OK </dev/null >/dev/null; [ -s "$T/code.png" ]; ok "windows can be drawn" $?
cd /; left=$(mine); for i in 1 2 3; do [ -n "$left" ] || break; /bin/sleep 1; left=$(mine); done
[ -z "$left" ]; ok "no process of this test is left" $?
expected=97   # a fixed number, so that a check that no longer runs is noticed
echo "$((n - failed)) of $n passed"; [ "$n" = "$expected" ] || { echo "FAIL  $expected checks expected"; exit 1; }; exit "$((failed > 0))"
