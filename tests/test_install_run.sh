#!/bin/bash
# install.sh --yes from start to end without root: a copy whose system paths lead to a temporary directory, with
# stand-ins for systemctl, nginx, apt and the like. Shows the logic, not that Ubuntu plays along (install-smoke.sh does).
# shellcheck disable=SC2319,SC2016  # stand-ins expand their own variables; $? of a condition is meant
set -u
SRC="${POCKET_RELAY_SOURCE:-$(cd "$(dirname "$0")/.." && pwd)}/server"; n=0; failed=0
# shellcheck source=/dev/null
. "$(dirname "$0")/tmpdir.sh" || exit 1   # sets T
trap end_test EXIT; R="$T/root"
ok() { n=$((n + 1)); if [ "$2" = 0 ]; then echo " ok   $1"; else echo "FAIL  $1"; failed=$((failed + 1)); fi; }
mkdir -p "$T/bin" "$R"/{etc/nginx/conf.d,etc/nginx/modules-enabled,etc/systemd/system,run/systemd/system,opt,var/lib/relay,usr/local/sbin}
cp -R "$SRC" "$T/server"
sed -E -i.bak -e "s#[\$]STAGE(\"?)/etc/#\$STAGE\1$R/etc/#g" -e "s#(^|[^A-Za-z.\$}/])/(etc|opt|var/lib|usr/local/sbin|run/systemd)/#\1$R/\2/#g" "$T/server/install.sh"
printf 'ID=ubuntu\nVERSION_ID=24.04\n' > "$R/etc/os-release"
# If that did not work (disk full), the copy would work on the real /etc and /opt
if [ ! -s "$T/server/install.sh" ] || grep -qE '(^|[^A-Za-z.$}/])/(etc|opt|var/lib|usr/local/sbin|run/systemd)/' "$T/server/install.sh"; then
  echo "FAIL  the copy of install.sh still has real system paths. Nothing was started."; exit 1
fi
stub systemctl <<S
echo "\$*" >> "$T/log"; case "\$1" in is-active) exit 0 ;; restart) [ ! -f "$T/restart-fails" ] ;; esac
S
stub id <<< '[ "${1:-}" = -u ] && echo 0; exit 0'
stub install <<'S'
a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift ;; *) a+=("$1") ;; esac; shift; done; exec /usr/bin/install "${a[@]}"
S
stub nginx <<< "[ ! -f '$T/nginx-fails' ]"
stub mktemp <<< "exec /usr/bin/mktemp -d '$T/tmp.XXXXXX'"   # a run that is killed cannot tidy up
stub dpkg-query <<< 'printf "install ok installed"'
stub ss <<< 'exit 0'
stub curl <<< 'printf ok'
for c in useradd usermod userdel sleep; do stub "$c" <<< 'exit 0'; done
need_stubs systemctl id install nginx mktemp dpkg-query ss curl useradd usermod userdel sleep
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

# Two steps: everything is written next to the old files first, then renamed
stub install <<S
for w in disk-full half stop; do   # each of these files names the target that goes wrong
  [ -f "$T/\$w" ] || continue; case "\$*" in *"\$(cat "$T/\$w")") ;; *) continue ;; esac
  case "\$w" in disk-full) exit 1 ;; half) head -c 100 "\${@: -2:1}" > "\${@: -1}"; exit 0 ;; stop) kill -TERM \$PPID; exit 0 ;; esac
done
a=(); while [ \$# -gt 0 ]; do case "\$1" in -o|-g) shift ;; *) a+=("\$1") ;; esac; shift; done; exec /usr/bin/install "\${a[@]}"
S
stub mv <<S
if [ -f "$T/killed" ]; then case "\$*" in *"/enroll.py") kill -9 \$PPID; exit 1 ;; esac; fi
if [ -f "$T/stop-later" ]; then case "\$*" in *"/enroll.py") kill -TERM \$PPID ;; esac; fi; exec /bin/mv "\$@"
S
need_stubs install mv
sums() { (cd "$R" && find . -type f -exec cksum {} + | sort); }
leftover() { [ -n "$(find "$R" -name '*.relay-new')" ]; }
for f in enroll.py pages.py relay-admin; do echo '# next version' >> "$T/server/gateway/$f"; done
same() { sums | cmp -s - "$T/before"; }
sums > "$T/before"; echo relay-admin.relay-new > "$T/half"; run --yes; rm "$T/half"; said "Is the disk full" && same; ok "a file that is only half written is noticed, nothing is replaced" $?
sums > "$T/before"; echo relay-admin.relay-new > "$T/stop"; run --yes; rm "$T/stop"; said "STOPPED before any file" && same; ok "stopped from outside while writing: nothing is replaced, nothing is left over" $?
sums > "$T/before"; echo relay-admin.relay-new > "$T/disk-full"; run --yes; said "Is the disk full"; ok "full disk while writing: the run stops and names it" $?; rm "$T/disk-full"
same; ok "full disk: no file is replaced and nothing is left over" $?
said "STOPPED before any file" && ! said "NOT FINISHED" && ! restarted relay-; ok "full disk: says that the gateway runs on, no restart" $?
run --check; ! said "not finished"; ok "full disk: --check does not speak of an unfinished run" $?
touch "$T/killed"; run --yes; rm "$T/killed"
cmp -s "$T/server/gateway/pages.py" "$R/opt/relay/pages.py" && ! cmp -s "$T/server/gateway/enroll.py" "$R/opt/relay/enroll.py"; ok "killed between two files: pages.py is new before enroll.py" $?
leftover; ok "killed: prepared files are still there" $?
sed -i.bak '$d' "$T/server/gateway/relay-admin"
run --yes; restarted relay-enroll && restarted relay-broker && cmp -s "$T/server/gateway/enroll.py" "$R/opt/relay/enroll.py"; ok "the next run finishes the job and restarts everything" $?
cmp -s "$T/server/gateway/relay-admin" "$R/usr/local/sbin/relay-admin" && ! leftover; ok "a prepared file from the killed run is not used" $?
echo '# one more version' >> "$T/server/gateway/enroll.py"; touch "$T/stop-later"; run --yes; rm "$T/stop-later"
said "NOT FINISHED" && ! leftover; x=$?; run --check; said "FAIL .*not finished" && [ "$x" = 0 ]; ok "stopped from outside while replacing: says so, and --check as well" $?
run --yes; restarted relay-enroll && restarted relay-broker; ok "and the next run restarts everything" $?

G=(DOMAIN=new.example.org AUTH_MODE=gitlab GITLAB_URL=https://gitlab.example.org GITLAB_CLIENT_ID=x GITLAB_GROUP=a "GITLAB_TOKEN_FILE=$T/token")
config "${G[@]}"; echo first > "$T/token"; touch -t 202001010000 "$T/token"; run --yes; [ "$(cat "$R/etc/relay/gitlab-token")" = first ]; ok "GitLab token is stored" $?
echo renewed > "$R/etc/relay/gitlab-token"; run --yes; [ "$(cat "$R/etc/relay/gitlab-token")" = renewed ]; ok "a forgotten old file does not replace a renewed token" $?
K="$R/etc/relay/gitlab-token"; echo newer > "$T/token"; touch -t 202002020000 "$K"
echo gitlab-token.relay-new > "$T/disk-full"; run --yes; rm "$T/disk-full"; [ "$(cat "$K")" = renewed ] && ! leftover; ok "full disk while storing the token: the old one stays whole" $?
run --yes; [ "$(cat "$K")" = newer ]; ok "and the next run stores the new one" $?
: > "$K"; run --yes; [ "$(cat "$K")" = newer ]; ok "an empty token from an earlier version is replaced, however new it is" $?
config "${G[@]}" MACHINES_PER_PERSON=4; sums > "$T/before"; echo /etc/relay/manifest.relay-new > "$T/disk-full"; run --yes; rm "$T/disk-full"; same; ok "full disk while writing the list of files: nothing is replaced" $?
config "${G[@]}"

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
expected=43   # a fixed number, so that a check that no longer runs is noticed
echo "$((n - failed)) of $n passed"; [ "$n" = "$expected" ] || { echo "FAIL  $expected checks expected"; exit 1; }; exit "$((failed > 0))"
