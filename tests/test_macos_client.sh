#!/bin/bash
# The macOS client without windows, launchd, Orca, network or your home directory: everything around it is a stand-in.
# shellcheck disable=SC2319,SC2181,SC2016  # stand-ins expand their own variables; $? of a condition is exactly what is meant here
[ "$(uname)" = Darwin ] || { echo "SKIPPED: macOS only"; exit 0; }
C="${POCKET_RELAY_SOURCE:-$(cd "$(dirname "$0")/.." && pwd)}/client/macos"; T=$(mktemp -d); mkdir "$T/bin"; n=0; failed=0
CA="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI$(printf 'A%.0s' {1..43})"
ADDRESS="wss://relay.example.org/r/secret$(printf 'x%.0s' {1..37})"
ok() { n=$((n + 1)); if [ "$2" = 0 ]; then echo " ok   $1"; else echo "FAIL  $1"; failed=$((failed + 1)); fi; }
stub() { { echo '#!/bin/bash'; cat; } > "$T/bin/$1"; chmod 755 "$T/bin/$1"; }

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
echo "launchctl $1" >> "$W/log"
case "$1" in bootstrap) touch "$W/up" ;; bootout) rm -f "$W/up" ;; print) [ -f "$W/up" ] && printf '\tstate = running\n\tpid = 4711\n' ;; esac
S
stub lsof <<'S'
[[ "$*" == *"-p 1 "* ]] && { echo header; echo "Orca 1 u 1 IPv4 0 0 TCP *:6771 (LISTEN)"; echo "Orca 1 u 2 IPv4 0 0 TCP 127.0.0.1:6770 (LISTEN)"; exit; }
[[ "$*" == *TCP:443* ]] && { [ ! -f "$W/refused" ] && echo connection; exit; }
[ -f "$W/phone" ] && echo connection
S
stub ps <<< 'echo "   01:07"'
stub open <<< 'echo "open $1" >> "$W/log"'
stub scutil <<< 'echo "Eve\"s Mac"'
stub sleep <<< 'if [ "$1" -gt 2 ]; then exec /bin/sleep "$1"; else exec /bin/sleep "0.$1"; fi'
stub curl <<S
for url; do :; done; echo "curl \$url" >> "\$W/log"
[ -f "\$W/offline" ] && exit 7
case "\$url" in
  */a/client-config) printf 'GATEWAY=relay.example.org\nHOST_CA=$CA\nPROFILE=%s\n' "\$(cat "\$W/profile" 2>/dev/null || echo orca)" ;;
  */a/health) printf ok ;;
  */a/new) cat > "\$W/new"; if [ -f "\$W/gitlab" ]; then l='"https://relay.example.org/a/k/abc"'; else l=null; fi; printf '{"request":"r1","secret":"s1","link":%s}' "\$l" ;;
  */a/finish) cat > "\$W/finish"; if grep -q '"code":"GOOD"' "\$W/finish"; then
      if grep -q '"new_address":true' "\$W/finish"; then a="\"\$(cat "\$W/address" 2>/dev/null || echo "$ADDRESS")\""; else a=null; fi; printf '{"port":20105,"address":%s}' "\$a"
    else printf '{"error":"wrong code"}'; fi ;;
  */a/leave) cat > "\$W/leave"; printf '{"removed":1}' ;;
esac
S

world() { W="$T/$1"; export W; mkdir -p "$W/home"; : > "$W/log"; D="$W/home/Library/Application Support/pocket-relay"; }
client() { HOME="$W/home" ORCA_CLI_COMMAND="$T/bin/orca" PATH="$T/bin:/usr/bin:/bin" QR_S="${QR_S:-30}" START_S=3 /bin/bash "$C/pocket-relay" "$@" 2>&1; }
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
P="$W/home/Library/LaunchAgents/local.pocket-relay.plist"; args=$(plutil -extract ProgramArguments json -o - "$P")
[[ "$args" == *"127.0.0.1:20105:127.0.0.1:6770"* ]]; ok "the tunnel leads to the port Orca really uses" $?
[[ "$args" == *StrictHostKeyChecking=yes* && "$args" == *HostKeyAlias=relay.example.org* && "$args" == *UpdateHostKeys=no* ]]; ok "the tunnel checks the gateway" $?
! grep -rq secret "$P" "$W/out"; ok "the secret address is not in the job or the output" $?
[ "$(cat "$W/qr")" = "orca://pair?code=invented" ] && last "pair 127.0.0.1"; ok "pairing code shown, then replaced" $?
client status | says "Tunnel:   connected"; ok "status: connected" $?
echo "old message" > "$D/tunnel.log"; client status | says "Tunnel:   connected"; ok "an old error message does not mean: disconnected" $?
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
  if [ "$phone" = 1 ]; then { sleep 2; touch "$W/phone"; } & fi
  QR_S=$limit QR_OPEN=$opened client phone > "$W/out"; wait
  case "$name" in
    expired) grep -q "The code has expired" "$W/out" ;; paired) grep -q "Your phone is connected" "$W/out" ;; closed) [ ! -s "$W/out" ] ;;
  esac && last "pair 127.0.0.1"; ok "pairing window, $name: code is worthless afterwards" $?
done

world stubborn; enrolled; touch "$W/stubborn"; QR_OPEN=1 client phone > "$W/out" 2>&1; r=$?
[ "$r" != 0 ] && grep -q "did not confirm" "$W/out"; ok "Orca does not replace the code: error instead of reassurance" $?

world windows; touch "$W/gitlab"
printf 'Continue~relay.example.org\nYes\nConnect\nContinue~GOOD\n' > "$W/buttons"; QR_OPEN=0 client app </dev/null >/dev/null
grep -q "open https://relay.example.org/a/k/abc" "$W/log" && [ "$(saved port)" = 20105 ] && last "pair 127.0.0.1"; ok "app: set up, sign in, connect, pair" $?
echo Disconnect > "$W/buttons"; touch "$W/refused"; client app >/dev/null; [ ! -e "$W/up" ] && [ ! -e "$W/home/Library/LaunchAgents/local.pocket-relay.plist" ]; ok "app: can disconnect even without a connection" $?
rm "$W/refused"; echo Connect > "$W/buttons"; touch "$W/orca-off"; client app >/dev/null; last "window ask | That did not work | Orca is not running. Open it first, then try again."; ok "app: understandable if Orca is not running" $?
rm "$W/orca-off"; touch "$W/offline" "$W/refused"; echo Connect > "$W/buttons"; client app >/dev/null; last "window ask | That did not work | The gateway does not answer. Are you online?"; ok "app: understandable without network" $?

world other; echo websocket > "$W/profile"; client setup relay.example.org >/dev/null
client on </dev/null | says "port N"; ok "websocket: asks for the port of the tool" $?
client port 70000 >/dev/null; [ $? = 1 ]; ok "websocket: impossible port refused" $?
client port 3773 >/dev/null; QR_OPEN=0 client on <<< GOOD >/dev/null
grep -q "127.0.0.1:20105:127.0.0.1:3773" "$W/home/Library/LaunchAgents/local.pocket-relay.plist" && [ "$(cat "$W/qr")" = "$ADDRESS" ] && ! grep -q "^pair" "$W/log"
ok "websocket: leads to that port, shows the address, leaves Orca alone" $?

app=$("$C/build-app.sh" "$T/build"); [ -x "$app/Contents/MacOS/start" ] && cmp -s "$C/pocket-relay" "$app/Contents/Resources/pocket-relay"; ok "the app can be built" $?
DIALOG_IMAGE="$T/code.png" /usr/bin/osascript -l JavaScript "$C/dialog.js" code Title Text OK </dev/null >/dev/null; [ -s "$T/code.png" ]; ok "windows can be drawn" $?
expected=37   # a fixed number, so that a check that no longer runs is noticed
echo "$((n - failed)) of $n passed"; [ "$n" = "$expected" ] || { echo "FAIL  $expected checks expected"; exit 1; }; exit "$((failed > 0))"
