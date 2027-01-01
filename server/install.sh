#!/bin/bash
# Sets up the relay gateway on a fresh Ubuntu 24.04 server. Running it again applies changes and nothing else.
#
#   sudo ./install.sh                     show what would be done, change nothing
#   sudo ./install.sh --yes               do it
#   sudo ./install.sh --check             is the installed gateway healthy? Changes nothing
#   sudo ./install.sh --uninstall [--yes] remove it. Keeps data, keys, certificate and packages
#   sudo ./install.sh --uninstall --purge --yes   also delete enrolments, host CA and users
#        ./install.sh --render DIR        only write all files to an empty directory, for review and tests
#
#   --config FILE   default: config.env next to this script, then /etc/relay/config.env
#   --any-os        try it on something other than Ubuntu 24.04
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SERVICES="relay-enroll relay-broker relay-sshd relay-enforcer"
NGINX_FILES="/etc/nginx/conf.d/relay-acme.conf /etc/nginx/conf.d/relay-https.conf /etc/nginx/modules-enabled/90-relay-stream.conf"
MODE=plan YES='' PURGE='' ANY_OS='' CONFIG='' RENDER_DIR='' STAGE='' FAILED=0
UNFINISHED=/etc/relay/unfinished APPLYING='' RESUME=''   # the file exists while running services may differ from the files

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,12s/^# \{0,1\}//p' "$0"; }
cleanup() {
  if [ "$APPLYING" = staging ]; then
    unstage
    printf '\ninstall.sh: STOPPED before any file of the gateway was replaced. It runs on as before. Fix the cause and run it again with --yes.\n' >&2
  elif [ -n "$APPLYING" ]; then
    unstage
    printf '\ninstall.sh: NOT FINISHED. Services may still run with the old settings. Fix the cause and run it again with --yes.\n' >&2
    printf 'To close the gateway until then: systemctl stop relay-sshd relay-broker\n' >&2
  fi
  if [ -n "$STAGE" ] && [ -z "$RENDER_DIR" ]; then rm -rf "$STAGE"; fi
}
trap cleanup EXIT; trap 'exit 130' INT TERM HUP

while [ $# -gt 0 ]; do
  case "$1" in
    --yes) YES=1 ;;
    --check) MODE=check ;;
    --uninstall) MODE=uninstall ;;
    --purge) PURGE=1 ;;
    --any-os) ANY_OS=1 ;;
    --render) MODE=render; RENDER_DIR="${2:-}"; [ -n "$RENDER_DIR" ] || die "--render needs a directory"; shift ;;
    --config) CONFIG="${2:-}"; [ -n "$CONFIG" ] || die "--config needs a file"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

# ---- Configuration: parsed strictly, never executed ----------------------------------------------------------------

DOMAIN='' PROFILE=orca AUTH_MODE=code GITLAB_URL='' GITLAB_CLIENT_ID='' GITLAB_GROUP='' GITLAB_TOKEN_FILE=''
VALID_HOURS=720 CHECK_SECONDS=60 GRACE_MINUTES=30 RETENTION_DAYS=30
MACHINES_PER_PERSON=5 PHONES_PER_MACHINE=10 PHONES_PER_IP=50 TUNNELS_PER_IP=50
REQUIRE_2FA='' DENY_EXTERNAL='' HELLO_EXTRA_FIELDS='' ACME_EMAIL='' TLS_CERT='' TLS_KEY=''

number() { # NAME VALUE MIN MAX
  if ! [[ "$2" =~ ^(0|[1-9][0-9]{0,5})$ ]] || [ "$2" -lt "$3" ] || [ "$2" -gt "$4" ]; then
    die "$1 must be a number from $3 to $4"
  fi
}

load_config() {
  local line key value n=0
  if [ -z "$CONFIG" ]; then
    if [ -f "$HERE/config.env" ]; then CONFIG="$HERE/config.env"; else CONFIG=/etc/relay/config.env; fi
  fi
  [ -f "$CONFIG" ] || die "no configuration. Copy config.example.env to config.env and edit it"
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1)); line=${line%$'\r'}
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]] || die "$CONFIG line $n: expected KEY=value"
    key=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]}
    [[ "$value" =~ ^[A-Za-z0-9._:/@,+-]*$ ]] || die "$CONFIG line $n: $key contains quotes, spaces or unusual characters"
    case "$key" in
      DOMAIN|PROFILE|AUTH_MODE|GITLAB_URL|GITLAB_CLIENT_ID|GITLAB_GROUP|GITLAB_TOKEN_FILE|VALID_HOURS|CHECK_SECONDS|GRACE_MINUTES|\
      RETENTION_DAYS|MACHINES_PER_PERSON|PHONES_PER_MACHINE|PHONES_PER_IP|TUNNELS_PER_IP|HELLO_EXTRA_FIELDS|ACME_EMAIL|\
      TLS_CERT|TLS_KEY|REQUIRE_2FA|DENY_EXTERNAL) printf -v "$key" '%s' "$value" ;;
      *) die "$CONFIG line $n: unknown setting $key" ;;
    esac
  done < "$CONFIG"

  [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$ ]] || die "DOMAIN must be a full host name in lower case"
  case "$PROFILE" in orca|websocket) ;; *) die "PROFILE must be orca or websocket" ;; esac
  case "$AUTH_MODE" in
    code) ;;
    gitlab)
      GITLAB_URL=${GITLAB_URL%/}
      [[ "$GITLAB_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._/-]+)?$ ]] || die "GITLAB_URL must start with https://"
      [ -n "$GITLAB_CLIENT_ID" ] || die "GITLAB_CLIENT_ID is missing"
      [[ "$GITLAB_GROUP" =~ ^[A-Za-z0-9_][A-Za-z0-9._/-]*$ ]] || die "GITLAB_GROUP must be the full path of a group" ;;
    *) die "AUTH_MODE must be code or gitlab" ;;
  esac
  for key in REQUIRE_2FA DENY_EXTERNAL; do   # not set: on, wherever there is a GitLab to ask
    if [ -z "${!key}" ]; then if [ "$AUTH_MODE" = gitlab ]; then printf -v "$key" yes; else printf -v "$key" no; fi; fi
    case "${!key}" in no) if [ "$AUTH_MODE" = gitlab ]; then say "WARNING: $key=no, the gateway does not check this" >&2; fi ;; yes) [ "$AUTH_MODE" = gitlab ] || die "$key only works with AUTH_MODE=gitlab" ;; *) die "$key must be yes or no" ;; esac
  done
  number VALID_HOURS "$VALID_HOURS" 1 8760
  number CHECK_SECONDS "$CHECK_SECONDS" 10 3600
  number GRACE_MINUTES "$GRACE_MINUTES" 1 1440
  number RETENTION_DAYS "$RETENTION_DAYS" 0 365
  number MACHINES_PER_PERSON "$MACHINES_PER_PERSON" 1 100
  number PHONES_PER_MACHINE "$PHONES_PER_MACHINE" 1 100
  number PHONES_PER_IP "$PHONES_PER_IP" 1 10000
  number TUNNELS_PER_IP "$TUNNELS_PER_IP" 1 10000
  [ $((GRACE_MINUTES * 60)) -gt $((CHECK_SECONDS * 2)) ] || die "GRACE_MINUTES must be more than twice CHECK_SECONDS"
  if [ -n "$TLS_CERT$TLS_KEY" ]; then
    [[ "$TLS_CERT" == /* && "$TLS_KEY" == /* ]] || die "TLS_CERT and TLS_KEY belong together and need absolute paths"
  fi
}

# ---- Files: everything is rendered into one tree first, then compared and copied -----------------------------------

put() { # SOURCE TARGET [MODE]
  mkdir -p "$STAGE$(dirname "$2")"
  sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@TLS_CERT@|$CERT|g" -e "s|@TLS_KEY@|$KEY|g" \
      -e "s|@PHONES_PER_IP@|$PHONES_PER_IP|g" -e "s|@TUNNELS_PER_IP@|$TUNNELS_PER_IP|g" \
      -e "s|@CONNECTIONS_PER_IP@|$((PHONES_PER_IP + TUNNELS_PER_IP))|g" \
      -e "s|@IPV6@|$IPV6|g" -e "s|@GITLAB@|$GITLAB|g" "$HERE/$1" > "$STAGE$2"
  chmod "${3:-644}" "$STAGE$2"
}

ssh_at_least_9_8() {
  local v; v=$(ssh -V 2>&1) || return 1
  [[ "$v" =~ OpenSSH_([0-9]+)\.([0-9]+) ]] || return 1
  [ $((BASH_REMATCH[1] * 100 + BASH_REMATCH[2])) -ge 908 ]
}

render() {
  CERT=${TLS_CERT:-/etc/letsencrypt/live/$DOMAIN/fullchain.pem} KEY=${TLS_KEY:-/etc/letsencrypt/live/$DOMAIN/privkey.pem}
  IPV6='# ' GITLAB='# '
  if [ -s /proc/net/if_inet6 ]; then IPV6=''; fi
  if [ "$AUTH_MODE" = gitlab ]; then GITLAB=''; fi

  put gateway/broker.py /opt/relay/broker.py
  put gateway/enroll.py /opt/relay/enroll.py
  put gateway/pages.py /opt/relay/pages.py
  put gateway/relay-keys /opt/relay/relay-keys 755
  put gateway/relay-admin /usr/local/sbin/relay-admin 755
  put gateway/relay-admin /usr/local/sbin/relay-block 755
  put templates/sshd_config /etc/relay/sshd_config
  put templates/nginx-acme.conf /etc/nginx/conf.d/relay-acme.conf
  put templates/nginx-https.conf /etc/nginx/conf.d/relay-https.conf
  put templates/nginx-stream.conf /etc/nginx/modules-enabled/90-relay-stream.conf
  local s; for s in $SERVICES; do put "templates/$s.service" "/etc/systemd/system/$s.service"; done

  # From OpenSSH 9.8 on, sshd punishes addresses with failed logins. Behind nginx that would lock out everybody at once.
  if ssh_at_least_9_8; then printf 'PerSourcePenaltyExemptList 127.0.0.1\n' >> "$STAGE/etc/relay/sshd_config"; fi

  printf '%s\n' "$DOMAIN" > "$STAGE/etc/relay/domain"
  printf 'PROFILE=%s\nPHONES_PER_MACHINE=%s\nHELLO_EXTRA_FIELDS=%s\n' "$PROFILE" "$PHONES_PER_MACHINE" "$HELLO_EXTRA_FIELDS" > "$STAGE/etc/relay/broker.env"
  {
    printf 'ORIGIN=https://%s\nPROFILE=%s\nAUTH_MODE=%s\nVALID_S=%s\nCHECK_S=%s\nGRACE_S=%s\nRETENTION_S=%s\nMACHINES_PER_PERSON=%s\n' \
      "$DOMAIN" "$PROFILE" "$AUTH_MODE" $((VALID_HOURS * 3600)) "$CHECK_SECONDS" $((GRACE_MINUTES * 60)) $((RETENTION_DAYS * 86400)) "$MACHINES_PER_PERSON"
    if [ "$AUTH_MODE" = gitlab ]; then
      printf 'GITLAB_URL=%s\nGITLAB_CLIENT_ID=%s\nGITLAB_GROUP=%s\nREQUIRE_2FA=%s\nDENY_EXTERNAL=%s\n' \
        "$GITLAB_URL" "$GITLAB_CLIENT_ID" "$GITLAB_GROUP" "$REQUIRE_2FA" "$DENY_EXTERNAL"
    fi
  } > "$STAGE/etc/relay/enroll.env"
  cp "$CONFIG" "$STAGE/etc/relay/config.env"
  chmod 644 "$STAGE"/etc/relay/*
  (cd "$STAGE" && find . -type f ! -path ./manifest | sed 's|^\.||' | sort) > "$STAGE/manifest"
}

changed() { ! cmp -s "$STAGE$1" "$1"; }
changed_files() { local f; while IFS= read -r f; do if changed "$f"; then say "$f"; fi; done < "$STAGE/manifest"; }

# ---- Preflight -----------------------------------------------------------------------------------------------------

need_root() { [ "$(id -u)" = 0 ] || die "run this as root (sudo)"; }

packages() { # prints the missing ones
  local p status list="nginx libnginx-mod-stream openssh-server python3 curl openssl"
  if [ -z "$TLS_CERT" ]; then list="$list certbot"; fi
  for p in $list; do
    status=$(dpkg-query -W -f '${Status}' "$p" 2>/dev/null) || status=
    [ "$status" = "install ok installed" ] || printf '%s ' "$p"
  done
}

port_owner() { local out; out=$(ss -Hltnp "sport = :$1"); case "$out" in '') ;; *'"nginx"'*) say nginx ;; *) say other ;; esac; }

# sshd refuses a key program below a directory that others can write to, and is right: they could replace it.
opt_is_safe() { [ -z "$(find /opt/. -maxdepth 0 \( -perm -020 -o -perm -002 \))" ]; }

preflight() {
  local os owner missing=0
  need_root
  # shellcheck source=/dev/null
  os=$(. /etc/os-release && printf '%s %s' "$ID" "$VERSION_ID")
  [ "$os" = "ubuntu 24.04" ] || [ -n "$ANY_OS" ] || die "written for Ubuntu 24.04, this is '$os'. Use --any-os to try anyway"
  [ -d /run/systemd/system ] || die "systemd is required"
  owner=$(port_owner 80); [ "$owner" != other ] || die "port 80 is used by another program"
  owner=$(port_owner 443); [ "$owner" != other ] || die "port 443 is used by another program"
  if [ "$owner" = nginx ] && [ ! -f /etc/nginx/modules-enabled/90-relay-stream.conf ]; then
    die "nginx already serves port 443 here. The gateway needs that port for itself, use a server of its own"
  fi
  if [ "$AUTH_MODE" = gitlab ] && [ ! -s /etc/relay/gitlab-token ] && [ ! -s "${GITLAB_TOKEN_FILE:-/nonexistent}" ]; then
    say "MISSING  GITLAB_TOKEN_FILE must name a file with the group access token"; missing=1
  fi
  if [ -n "$TLS_CERT" ]; then
    if [ ! -s "$TLS_CERT" ] || [ ! -s "$TLS_KEY" ]; then say "MISSING  TLS_CERT or TLS_KEY does not exist"; missing=1; fi
  elif ! getent ahosts "$DOMAIN" >/dev/null; then
    say "MISSING  $DOMAIN has no DNS record yet. Create it and point it to this server"; missing=1
  fi
  if ! opt_is_safe; then say "MISSING  /opt is writable for other users. sshd would refuse every computer. Fix: chmod 755 /opt"; missing=1; fi
  return "$missing"
}

# ---- Actions -------------------------------------------------------------------------------------------------------

plan() {
  local p files s
  p=$(packages); files=$(changed_files)
  if [ -f "$UNFINISHED" ]; then say "The last run was not finished. All services will be restarted."; say; fi
  say "Gateway: $DOMAIN, profile: $PROFILE, enrolment: $AUTH_MODE"
  if [ "$PROFILE" = websocket ]; then say "Profile websocket: the gateway does not check content. The tool itself must authenticate its users."; fi
  step "Packages to install"; say "${p:-none}"
  step "Files to write or change"; say "${files:-none}"
  step "Users, keys, certificate"
  for s in relay relay-tunnel; do if ! id "$s" >/dev/null 2>&1; then say "create user $s"; fi; done
  if [ ! -f /etc/relay/ssh/host_ca.pub ]; then say "create SSH host CA and host key in /etc/relay/ssh"; fi
  if [ -z "$TLS_CERT" ] && [ ! -f "$CERT" ]; then say "request a certificate for $DOMAIN from Let's Encrypt (accepts their terms of service)"; fi
  step "Services"; say "enable $SERVICES, reload nginx"
  say; say "Open in your firewall: TCP 443 and 80 from everywhere. The relay needs nothing else."
}

# Files are replaced in two steps, so that a full disk or an interruption cannot leave half of a new version behind:
# first every new file is written next to the old one, and only when all of them are there, they are renamed.
unstage() {
  local f; while IFS= read -r f; do rm -f "$f.relay-new"; done < "$STAGE/manifest"
  rm -f /etc/relay/gitlab-token.relay-new /etc/relay/manifest.relay-new
}
prepare() { # SOURCE TARGET MODE
  { mkdir -p "$(dirname "$2")" && install -m "$3" -o root -g root "$1" "$2.relay-new" && cmp -s "$1" "$2.relay-new"; } || die "cannot write $2.relay-new. Is the disk full?"
}
stage_files() {
  local f mode
  unstage   # left over from a run that was killed
  while IFS= read -r f; do
    changed "$f" || continue
    mode=644; if [ -x "$STAGE$f" ]; then mode=755; fi
    prepare "$STAGE$f" "$f" "$mode"
  done < "$STAGE/manifest"
  prepare "$STAGE/manifest" /etc/relay/manifest 644
  # The token only if it is newer, otherwise a forgotten file would bring back one that was renewed since. An empty one is never kept.
  if [ "$AUTH_MODE" = gitlab ] && [ -s "${GITLAB_TOKEN_FILE:-/nonexistent}" ] &&
     { [ "$GITLAB_TOKEN_FILE" -nt /etc/relay/gitlab-token ] || [ ! -s /etc/relay/gitlab-token ]; }; then
    prepare "$GITLAB_TOKEN_FILE" /etc/relay/gitlab-token 600
  fi
}
copy() { # puts one prepared file in place, returns 0 if there was one
  [ -f "$1.relay-new" ] || return 1
  mv -f "$1.relay-new" "$1" || die "cannot write $1"
  say "wrote $1"
}
# pages.py first: enroll.py needs it. If a run is killed in between, the old enroll.py still starts with the new pages.py.
in_order() { grep '/pages\.py$' "$STAGE/manifest"; grep -v '/pages\.py$' "$STAGE/manifest"; }

nginx_apply() { # FILE...: installs nginx files, and takes them back if nginx does not accept them
  local f backup any=$RESUME
  backup=$(mktemp -d) && [ -d "$backup" ] || die "no temporary directory. Is the disk full?"
  for f in "$@"; do if [ -f "$f" ]; then cp -p "$f" "$backup/"; fi; done
  for f in "$@"; do if copy "$f"; then any=1; fi; done
  if ! nginx -t 2>"$backup/log"; then
    cat "$backup/log" >&2
    for f in "$@"; do if [ -f "$backup/$(basename "$f")" ]; then cp -p "$backup/$(basename "$f")" "$f"; else rm -f "$f"; fi; done
    rm -rf "$backup"; die "nginx rejects the configuration. The previous one is back in place"
  fi
  rm -rf "$backup"
  if ! systemctl is-active --quiet nginx; then systemctl enable --now nginx; elif [ -n "$any" ]; then systemctl reload nginx; fi
}

apply() {
  local p f s try dirty='' restart=" "
  APPLYING=staging
  p=$(packages)
  if [ -n "$p" ]; then
    step "Installing packages"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    # shellcheck disable=SC2086  # a list of package names
    apt-get install -y -q --no-install-recommends $p
    render   # the version of OpenSSH is known now
  fi

  step "Users and directories"
  for s in relay relay-tunnel; do
    id "$s" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$s"
  done
  usermod -p '*' relay-tunnel   # no password, but not "locked" either: sshd refuses keys for locked accounts
  install -d -m 755 -o root -g root /etc/relay /etc/relay/ssh /etc/relay/blocked /opt/relay /var/lib/relay-acme
  if [ -f "$UNFINISHED" ]; then
    say "the last run was not finished: restarting everything"; RESUME=1; dirty=1; restart=" ${SERVICES// /  } "
  fi
  stage_files
  : > "$UNFINISHED"
  APPLYING=1
  if copy /etc/relay/gitlab-token; then
    restart="$restart relay-enroll "; say "stored the GitLab token in /etc/relay/gitlab-token, you can delete $GITLAB_TOKEN_FILE"
  fi

  step "Files"
  while IFS= read -r f; do
    case " $NGINX_FILES " in *" $f "*) continue ;; esac
    if copy "$f"; then
      case "$f" in
        */systemd/*) dirty=1; s=$(basename "$f" .service); restart="$restart $s " ;;
        */enroll.*|*/pages.py) restart="$restart relay-enroll " ;;
        */broker.*) restart="$restart relay-broker " ;;
        */relay-admin) restart="$restart relay-enforcer " ;;
        */sshd_config) restart="$restart relay-sshd " ;;
      esac
    fi
  done < <(in_order)
  copy /etc/relay/manifest >/dev/null

  if [ ! -f /etc/relay/ssh/host_ca.pub ]; then
    ssh-keygen -q -t ed25519 -N '' -C relay-host-ca -f /etc/relay/ssh/host_ca; say "created the SSH host CA"
  fi
  chmod 644 /etc/relay/ssh/host_ca.pub   # relay-enroll hands it out
  f=''; if [ -f /etc/relay/ssh/host_key-cert.pub ]; then f=$(ssh-keygen -Lf /etc/relay/ssh/host_key-cert.pub); fi
  if [[ "$f" != *" $DOMAIN"$'\n'* ]]; then   # first installation, or DOMAIN changed
    /usr/local/sbin/relay-admin rotate-host-key --no-restart; restart="$restart relay-sshd "
  fi

  step "Services"
  if [ -n "$dirty" ]; then systemctl daemon-reload; fi
  for s in $SERVICES; do
    systemctl enable --quiet "$s"
    case "$restart" in *" $s "*) systemctl restart "$s" ;; *) systemctl start "$s" ;; esac
  done

  step "nginx and certificate"
  nginx_apply /etc/nginx/conf.d/relay-acme.conf
  if [ -z "$TLS_CERT" ] && [ ! -f "$CERT" ]; then
    local contact=(--register-unsafely-without-email); if [ -n "$ACME_EMAIL" ]; then contact=(-m "$ACME_EMAIL"); fi
    for try in 1 2 3; do
      certbot certonly -n --agree-tos "${contact[@]}" --webroot -w /var/lib/relay-acme -d "$DOMAIN" --deploy-hook 'systemctl reload nginx' && break
      [ "$try" -lt 3 ] || die "no certificate. Check that $DOMAIN points here and port 80 is open, then run this again"
      sleep 30
    done
  fi
  nginx_apply /etc/nginx/conf.d/relay-https.conf /etc/nginx/modules-enabled/90-relay-stream.conf
  rm -f "$UNFINISHED"; APPLYING=''

  step "Check"
  sleep 3
  check || die "installed, but the check found problems (see above)"
  step "Done"
  say "On your computer, set up the gateway $DOMAIN and compare the host CA:"
  ssh-keygen -lf /etc/relay/ssh/host_ca.pub
  if [ "$AUTH_MODE" = code ]; then say "Then create a code for that computer:  sudo relay-admin invite"; fi
}

result() { if [ "$1" = 0 ]; then say " ok   $2"; else say " FAIL $2"; FAILED=1; fi; }

ssh_banner() { # what answers on 443 if the client speaks SSH?
  (exec 3<>/dev/tcp/127.0.0.1/443 && printf 'SSH-2.0-check\r\n' >&3 && IFS= read -r -t 10 line <&3 && printf '%s' "$line") 2>/dev/null
}

check() {
  local s out rc files
  FAILED=0
  if [ -f "$UNFINISHED" ]; then result 1 "the last run was not finished, services may run with old settings. Run it again with --yes"; fi
  for s in $SERVICES nginx; do rc=0; systemctl is-active --quiet "$s" || rc=1; result $rc "service $s is running"; done
  files=$(changed_files); rc=0; [ -z "$files" ] || rc=1
  result $rc "installed files match this version and configuration${files:+, different: ${files//$'\n'/ }}"
  out=$(curl -sS -m 10 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/a/health" 2>&1) || true
  rc=0; [ "$out" = ok ] || rc=1; result $rc "enrolment answers on 443 with a valid certificate ($out)"
  out=$(ssh_banner) || true
  rc=0; [[ "$out" == SSH-2.0-* ]] || rc=1; result $rc "SSH answers on 443 as well"
  out=$(ss -Hltn | awk '$4 !~ /^(127\.0\.0\.1|\[::1\]):/ && $4 ~ /:(2222|2223|7000|7100|8443|2[0-9][0-9][0-9][0-9])$/ {print $4}')
  rc=0; [ -z "$out" ] || rc=1; result $rc "inner ports listen on 127.0.0.1 only${out:+, open: $out}"
  rc=0; openssl x509 -checkend 1209600 -noout -in "$CERT" >/dev/null 2>&1 || rc=1; result $rc "certificate is valid for 14 more days"
  rc=0; python3 -Ic 'import json, sys, time
sys.exit(not all(json.load(open(f"/var/lib/relay/{n}.json"))["valid_until"] > time.time() for n in ("routes", "keys")))' 2>/dev/null || rc=1
  result $rc "lists of valid computers are fresh"
  rc=0; /usr/sbin/sshd -t -f /etc/relay/sshd_config 2>/dev/null || rc=1; result $rc "sshd accepts its configuration"
  rc=0; opt_is_safe || rc=1; result $rc "only root can write to /opt (sshd insists on it)"
  if [ -e /etc/relay/branding ]; then rc=0; out=$(python3 -I /opt/relay/pages.py /etc/relay/branding 2>&1) || rc=1
    if [ $rc = 0 ]; then result 0 "branding: accepted"; else say " note the branding is not used, the page stays neutral: ${out##*$'\n'}"; fi   # the gateway works all the same
  fi
  if [ -f /etc/relay/ssh/host_ca ]; then say " note the private key of the host CA is on this server. Better: move it away, see docs/operations.md"; fi
  return "$FAILED"
}

purge() {
  local s
  rm -rf /etc/relay /var/lib/relay /var/lib/relay-acme
  for s in relay relay-tunnel; do if id "$s" >/dev/null 2>&1; then userdel "$s"; fi; done
  say "Deleted keys, token, enrolments and users."
}

uninstall() {
  local f s
  need_root
  if [ ! -f /etc/relay/manifest ]; then   # programs are gone already, --purge may still have work to do
    if [ -z "$PURGE" ] || { [ ! -e /etc/relay ] && [ ! -e /var/lib/relay ]; }; then die "nothing installed here (no /etc/relay/manifest)"; fi
    if [ -n "$YES" ]; then purge; else say "Would delete: /etc/relay, /var/lib/relay, users relay and relay-tunnel. Add --yes to do it."; fi
    return
  fi
  if [ -z "$YES" ]; then
    say "Would stop and disable: $SERVICES"; say "Would delete:"; cat /etc/relay/manifest
    if [ -n "$PURGE" ]; then say "/etc/relay (host CA, token), /var/lib/relay (enrolments), users relay and relay-tunnel"
    else say "Would keep: /etc/relay/ssh, /etc/relay/blocked, /etc/relay/branding, /etc/relay/gitlab-token, /var/lib/relay"; fi
    say "Would keep: packages and the Let's Encrypt certificate"; say; say "Nothing changed. Add --yes to do it."; return
  fi
  # shellcheck disable=SC2086  # a list of service names
  systemctl disable --now $SERVICES || true
  while IFS= read -r f; do
    case "$f" in
      *..*) ;;
      /opt/relay/*|/etc/relay/*|/usr/local/sbin/relay-*|/etc/systemd/system/relay-*|/etc/nginx/*relay-*) rm -f "$f" "$f.relay-new" ;;
    esac
  done < /etc/relay/manifest
  rm -f /etc/relay/manifest "$UNFINISHED"; rmdir /opt/relay /var/lib/relay-acme 2>/dev/null || true
  systemctl daemon-reload
  if systemctl is-active --quiet nginx; then nginx -t && systemctl reload nginx; fi
  if [ -n "$PURGE" ]; then purge; fi
  say "Removed. If you no longer need the certificate: certbot delete --cert-name <your domain>"
}

# ---- Main ----------------------------------------------------------------------------------------------------------

if [ "$MODE" = uninstall ]; then uninstall; exit; fi
load_config
if [ "$MODE" = render ]; then
  mkdir -p "$RENDER_DIR"; [ -z "$(ls -A "$RENDER_DIR")" ] || die "$RENDER_DIR is not empty"
  STAGE=$(cd "$RENDER_DIR" && pwd)
else
  STAGE=$(mktemp -d) && [ -d "$STAGE" ] || { STAGE=''; die "no temporary directory. Is the disk full?"; }
fi
render
case "$MODE" in
  render) say "written to $STAGE" ;;
  check) need_root; check ;;
  plan)
    ready=0; preflight || ready=1
    if [ -z "$YES" ]; then plan; say; fi
    [ "$ready" = 0 ] || die "fix the lines marked MISSING first. Nothing changed"
    if [ -n "$YES" ]; then apply; else say "Nothing changed. Add --yes to do it."; fi ;;
esac
