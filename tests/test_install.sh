#!/bin/bash
# install.sh as far as it can be checked without root: configuration, rendering, and that it changes nothing by itself.
# Installing for real is covered by tests/install-smoke.sh on a disposable Ubuntu machine.
# shellcheck disable=SC2319  # $? of a condition is exactly what is meant here
set -u
I="$(cd "$(dirname "$0")/.." && pwd)/server/install.sh"; n=0; failed=0
# shellcheck source=/dev/null
. "$(dirname "$0")/tmpdir.sh" || exit 1   # sets T
trap end_test EXIT
ok() { n=$((n + 1)); if [ "$2" = 0 ]; then echo " ok   $1"; else echo "FAIL  $1"; failed=$((failed + 1)); fi; }
render() { # NAME, configuration on stdin
  cat > "$T/$1.env"; /bin/bash "$I" --render "$T/$1" --config "$T/$1.env" > "$T/$1.out" 2>&1
}
has() { grep -qF -- "$2" "$T/$1"; }

render code <<< 'DOMAIN=relay.example.org'; ok "smallest configuration renders" $?
has code/etc/relay/broker.env PROFILE=orca; ok "profile orca is the default" $?
has code/etc/systemd/system/relay-enroll.service '# LoadCredential'; ok "mode code: no GitLab token needed" $?
! grep -rqE '@[A-Z][A-Z0-9_]*@' "$T/code"; ok "no placeholder is left" $?
[ -x "$T/code/usr/local/sbin/relay-block" ] && [ ! -x "$T/code/opt/relay/enroll.py" ]; ok "programs are executable, the rest is not" $?
cmp -s <(cd "$T/code" && find . -type f ! -name manifest | sed 's|^\.||' | sort) "$T/code/manifest"; ok "manifest lists every file" $?

render gitlab <<'C'
# with comments, empty lines and Windows line ends

DOMAIN=relay.example.org
PROFILE=websocket
AUTH_MODE=gitlab
GITLAB_URL=https://gitlab.example.org/
GITLAB_CLIENT_ID=0123abc
GITLAB_GROUP=example/relay
GITLAB_TOKEN_FILE=/root/gitlab-token
VALID_HOURS=1
PHONES_PER_IP=70
TUNNELS_PER_IP=30
REQUIRE_2FA=yes
C
ok "GitLab configuration renders" $?
has gitlab/etc/relay/enroll.env GITLAB_URL=https://gitlab.example.org && has gitlab/etc/relay/enroll.env GITLAB_GROUP=example/relay && has gitlab/etc/relay/enroll.env VALID_S=3600 && has gitlab/etc/relay/enroll.env REQUIRE_2FA=yes && has gitlab/etc/relay/enroll.env DENY_EXTERNAL=yes; ok "settings reach the enrolment service" $?
grep -q '^LoadCredential=gitlab-token:' "$T/gitlab/etc/systemd/system/relay-enroll.service"; ok "the token is passed as a systemd credential" $?
G='DOMAIN=relay.example.org\nAUTH_MODE=gitlab\nGITLAB_URL=https://gitlab.example.org\nGITLAB_CLIENT_ID=x\nGITLAB_GROUP=a\n'
printf %b "$G" | render safe; has safe/etc/relay/enroll.env REQUIRE_2FA=yes && has safe/etc/relay/enroll.env DENY_EXTERNAL=yes && ! has safe.out WARNING; ok "GitLab: second factor and no external accounts are the default" $?
printf %b "${G}REQUIRE_2FA=no\nDENY_EXTERNAL=no\n" | render open; has open/etc/relay/enroll.env REQUIRE_2FA=no && has open.out "WARNING: REQUIRE_2FA=no" && has open.out "WARNING: DENY_EXTERNAL=no"; ok "GitLab: switching them off works, with a loud warning" $?
has gitlab/etc/relay/broker.env PROFILE=websocket; ok "profile reaches the broker" $?
has gitlab/etc/nginx/modules-enabled/90-relay-stream.conf 'relay_ip 100;'; ok "limits reach nginx" $?
printf 'DOMAIN=relay.example.org\r\n' | render crlf; ok "Windows line ends" $?

i=0
while IFS='|' read -r what lines; do
  i=$((i + 1)); printf '%b\n' "$lines" | render "bad$i" && r=1 || r=0
  [ "$r" = 0 ] && [ -s "$T/bad$i.out" ] && [ ! -e "$T/bad$i/manifest" ]; ok "refused: $what" $?
done <<'C'
no DOMAIN|AUTH_MODE=code
command in a value|DOMAIN=$(id).example.org
quotes|DOMAIN="relay.example.org"
separator for sed or nginx|DOMAIN=relay.example.org\nTLS_CERT=/a;b\nTLS_KEY=/c
unknown setting|DOMAIN=relay.example.org\nDOMIAN=x
unknown mode|DOMAIN=relay.example.org\nAUTH_MODE=github
unknown profile|DOMAIN=relay.example.org\nPROFILE=http
GitLab without group|DOMAIN=relay.example.org\nAUTH_MODE=gitlab\nGITLAB_URL=https://gitlab.example.org\nGITLAB_CLIENT_ID=x
GitLab without TLS|DOMAIN=relay.example.org\nAUTH_MODE=gitlab\nGITLAB_URL=http://gitlab.example.org\nGITLAB_CLIENT_ID=x\nGITLAB_GROUP=a
second factor without GitLab|DOMAIN=relay.example.org\nREQUIRE_2FA=yes
neither yes nor no|DOMAIN=relay.example.org\nDENY_EXTERNAL=true
no number|DOMAIN=relay.example.org\nVALID_HOURS=soon
number out of range|DOMAIN=relay.example.org\nVALID_HOURS=99999
grace shorter than two checks|DOMAIN=relay.example.org\nGRACE_MINUTES=1\nCHECK_SECONDS=60
half a certificate|DOMAIN=relay.example.org\nTLS_CERT=/a
C

/bin/bash "$I" --render "$T/code" --config "$T/code.env" >/dev/null 2>&1 && r=1 || r=0; ok "does not render into a directory that is not empty" "$r"
if [ "$(id -u)" != 0 ]; then
  for mode in "" --check --uninstall --yes; do
    # shellcheck disable=SC2086  # empty means: no argument
    out=$(/bin/bash "$I" --config "$T/code.env" $mode 2>&1); [ $? = 1 ] && [[ "$out" == *root* ]]; ok "without root, '${mode:-no option}' stops" $?
  done
fi
expected=34; if [ "$(id -u)" = 0 ]; then expected=30; fi   # a fixed number, so that a check that no longer runs is noticed
echo "$((n - failed)) of $n passed"; [ "$n" = "$expected" ] || { echo "FAIL  $expected checks expected"; exit 1; }; exit "$((failed > 0))"
