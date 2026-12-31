#!/bin/bash
# install.sh --yes from start to end without root: a copy whose system paths lead to a temporary directory, with
# stand-ins for systemctl, nginx, apt and the like. Shows the logic, not that Ubuntu plays along (install-smoke.sh does).
# shellcheck disable=SC2319,SC2016  # stand-ins expand their own variables; $? of a condition is meant
set -u
SRC="${POCKET_RELAY_SOURCE:-$(cd "$(dirname "$0")/.." && pwd)}/server"; T=$(cd "$(mktemp -d)" && pwd -P); R="$T/root"; n=0; failed=0
ok() { n=$((n + 1)); if [ "$2" = 0 ]; then echo " ok   $1"; else echo "FAIL  $1"; failed=$((failed + 1)); fi; }
mkdir -p "$T/bin" "$R"/{etc/nginx/conf.d,etc/nginx/modules-enabled,etc/systemd/system,run/systemd/system,opt,var/lib/relay,usr/local/sbin}
cp -R "$SRC" "$T/server"
sed -E -i.bak -e "s#[\$]STAGE(\"?)/etc/#\$STAGE\1$R/etc/#g" -e "s#(^|[^A-Za-z.\$}/])/(etc|opt|var/lib|usr/local/sbin|run/systemd)/#\1$R/\2/#g" "$T/server/install.sh"
printf 'ID=ubuntu\nVERSION_ID=24.04\n' > "$R/etc/os-release"
stub() { { echo '#!/bin/bash'; cat; } > "$T/bin/$1"; chmod 755 "$T/bin/$1"; }
stub systemctl <<S
echo "\$*" >> "$T/log"; case "\$1" in is-active) exit 0 ;; restart) [ ! -f "$T/restart-fails" ] ;; esac
S
stub id <<< '[ "${1:-}" = -u ] && echo 0; exit 0'
stub install <<'S'
a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift ;; *) a+=("$1") ;; esac; shift; done; exec /usr/bin/install "${a[@]}"
S
stub nginx <<< "[ ! -f '$T/nginx-fails' ]"
stub dpkg-query <<< 'printf "install ok installed"'
stub ss <<< 'exit 0'
stub curl <<< 'printf ok'
for c in useradd usermod userdel sleep; do stub "$c" <<< 'exit 0'; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=x -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
config() { printf '%s\n' "TLS_CERT=$T/cert.pem" "TLS_KEY=$T/key.pem" "$@" > "$T/config.env"; }
run() { : > "$T/log"; ETC_DIR="$R/etc/relay" PATH="$T/bin:$PATH" /bin/bash "$T/server/install.sh" --config "$T/config.env" "$@" > "$T/out" 2>&1; }
restarted() { grep -q "^restart $1" "$T/log"; }
said() { grep -qi -- "$1" "$T/out"; }
# The final check asks the real sshd and a real port, which cannot succeed here. "Done" is therefore not expected.
installed() { said "== Check"; }

config DOMAIN=relay.example.org
run; [ ! -e "$R/etc/relay" ]; ok "without --yes nothing is written" $?
chmod 777 "$R/opt"; run --yes; said "/opt is writable" && [ ! -e "$R/etc/relay" ]; ok "refuses a directory for programs that others can write to" $?; chmod 755 "$R/opt"
run --yes; installed; ok "first run gets through to the check" $?
[ -f "$R/opt/relay/broker.py" ] && [ -f "$R/etc/relay/ssh/host_key-cert.pub" ] && [ -f "$R/etc/nginx/modules-enabled/90-relay-stream.conf" ]; ok "files, host key and nginx are in place" $?
restarted relay-enroll && restarted relay-sshd; ok "new services are restarted" $?
[ "$(stat -c %a "$R/etc/relay/ssh/host_ca.pub" 2>/dev/null || stat -f %Lp "$R/etc/relay/ssh/host_ca.pub")" = 644 ]; ok "relay-enroll may read the public CA key" $?

mv "$R/etc/relay/ssh/host_ca" "$T/host_ca"   # moved off the server, as recommended
config DOMAIN=new.example.org MACHINES_PER_PERSON=2
run --yes; ok "M4 aborts if a new DOMAIN needs the CA that is not here" $((! $?))
said "not finished"; ok "M4 says loudly that services may still run with old settings" $?
run --check; said "FAIL .*not finished"; ok "M4 --check reports it as well" $?
run; said "not finished"; ok "M4 so does the plan" $?
cp "$T/host_ca" "$R/etc/relay/ssh/host_ca"; run --yes; restarted relay-enroll && restarted relay-broker && restarted relay-sshd; ok "M4 the next run restarts all services although no file changes" $?
grep -q "^reload nginx" "$T/log"; ok "M4 and reloads nginx" $?
run --yes; ! restarted relay-; ok "nothing to do: no restart" $?
touch "$T/restart-fails"; config DOMAIN=new.example.org MACHINES_PER_PERSON=3; run --yes; rm "$T/restart-fails"; said "not finished"
run --yes; restarted relay-enroll; ok "M4 a restart that failed is made up for" $?
config DOMAIN=new.example.org PHONES_PER_IP=60; touch "$T/nginx-fails"; run --yes; rm "$T/nginx-fails"
grep -q "relay_phones 50;" "$R/etc/nginx/conf.d/relay-https.conf"; ok "nginx refuses: its previous configuration is back" $?
run --yes; grep -q "relay_phones 60;" "$R/etc/nginx/conf.d/relay-https.conf" && grep -q "^reload nginx" "$T/log"; ok "and the next run applies the new one" $?

G=(DOMAIN=new.example.org AUTH_MODE=gitlab GITLAB_URL=https://gitlab.example.org GITLAB_CLIENT_ID=x GITLAB_GROUP=a "GITLAB_TOKEN_FILE=$T/token")
config "${G[@]}"; echo first > "$T/token"; touch -t 202001010000 "$T/token"; run --yes; [ "$(cat "$R/etc/relay/gitlab-token")" = first ]; ok "GitLab token is stored" $?
echo renewed > "$R/etc/relay/gitlab-token"; run --yes; [ "$(cat "$R/etc/relay/gitlab-token")" = renewed ]; ok "a forgotten old file does not replace a renewed token" $?

B="$R/etc/relay/branding"; mkdir -p "$B"; chmod 755 "$B"; echo '{"name": "Our relay"}' > "$B/branding.json"; chmod 644 "$B/branding.json"
run --check; said "ok .*branding: accepted"; ok "--check: branding is accepted" $?
chmod 600 "$B/branding.json"; run --check; said "note .*branding .*for the service"; ok "--check: says that the service cannot read the branding" $?
echo '{"nam": "x"}' > "$B/branding.json"; run --check; said "note .*branding .*unknown key" && ! said "FAIL .*branding"; ok "--check: says why the branding is refused, as a note: the gateway works" $?
echo '# changed' >> "$T/server/gateway/pages.py"; run --yes; restarted relay-enroll && ! restarted relay-broker; ok "new pages restart the enrolment service only" $?
said "note .*branding .*unknown key" && ! said "FAIL .*branding"; ok "an update with a broken branding does not fail because of it" $?
[ -f "$B/branding.json" ]; ok "an update leaves the branding alone" $?

touch "$R/var/lib/relay/relay.db"
run --uninstall; [ -f "$R/opt/relay/broker.py" ]; ok "uninstall without --yes changes nothing" $?
run --uninstall --yes; [ ! -e "$R/opt/relay" ] && [ ! -e "$R/usr/local/sbin/relay-block" ] && [ -f "$R/etc/relay/ssh/host_ca" ] && [ -f "$R/var/lib/relay/relay.db" ]; ok "uninstall removes programs, keeps data" $?
run --uninstall --purge --yes; [ ! -e "$R/etc/relay" ] && [ ! -e "$R/var/lib/relay" ]; ok "a later --purge still removes keys, token and database" $?
expected=27   # a fixed number, so that a check that no longer runs is noticed
echo "$((n - failed)) of $n passed"; [ "$n" = "$expected" ] || { echo "FAIL  $expected checks expected"; exit 1; }; exit "$((failed > 0))"
