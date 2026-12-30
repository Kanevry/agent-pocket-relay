#!/bin/bash
# Installs the gateway for real, checks it, installs again, blocks, uninstalls. ONLY for a disposable Ubuntu 24.04
# machine: it changes the system. Uses a certificate of its own instead of Let's Encrypt.
#   sudo DISPOSABLE=yes tests/install-smoke.sh
set -euo pipefail
if [ "${DISPOSABLE:-}" != yes ] || [ "$(id -u)" != 0 ]; then echo "needs root and DISPOSABLE=yes, read the first lines"; exit 2; fi
R="$(cd "$(dirname "$0")/.." && pwd)"; T=$(mktemp -d); D=relay.example.org
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$D" -addext "subjectAltName=DNS:$D" \
  -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
printf 'DOMAIN=%s\nTLS_CERT=%s\nTLS_KEY=%s\n' "$D" "$T/cert.pem" "$T/key.pem" > "$T/config.env"
export CURL_CA_BUNDLE="$T/cert.pem"
finish() { local rc=$?; if [ "$rc" != 0 ]; then journalctl --no-pager -n 40 -u "relay-*"; fi; exit "$rc"; }
trap finish EXIT

echo "### refuses a writable /opt (GitHub runners have one)"
chmod 777 /opt; if "$R/server/install.sh" --config "$T/config.env" --yes; then exit 1; fi; [ ! -e /etc/relay ]; chmod 755 /opt

echo "### plan changes nothing";  "$R/server/install.sh" --config "$T/config.env"; [ ! -e /etc/relay ]
echo "### install";               "$R/server/install.sh" --config "$T/config.env" --yes
echo "### again: nothing to do";  out=$("$R/server/install.sh" --config "$T/config.env" --yes); echo "$out"; [[ "$out" != *"wrote "* ]]
echo "### services survive a restart"
systemctl restart relay-enroll relay-broker relay-sshd relay-enforcer nginx; sleep 4; "$R/server/install.sh" --check

echo "### enrol, tunnel, block"
ssh-keygen -q -t ed25519 -N '' -f "$T/id"
json() { python3 -Ic 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
post() { curl -sS --resolve "$D:443:127.0.0.1" --data-binary @- "https://$D$1"; }
r=$(printf '{"key":"%s","name":"smoke"}' "$(cut -d' ' -f1,2 "$T/id.pub")" | post /a/new)
code=$(relay-admin invite | sed -n 's/^ *\([A-Z2-7-]\{19\}\)$/\1/p')
port=$(printf '{"request":"%s","secret":"%s","code":"%s"}' "$(json request <<<"$r")" "$(json secret <<<"$r")" "$code" | post /a/finish | json port)
printf '@cert-authority %s %s\n' "$D" "$(cut -d' ' -f1,2 /etc/relay/ssh/host_ca.pub)" > "$T/known_hosts"
ssh -F none -N -T -p 443 -i "$T/id" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o "HostKeyAlias=$D" \
  -o "UserKnownHostsFile=$T/known_hosts" -o ExitOnForwardFailure=yes -R "127.0.0.1:$port:127.0.0.1:9" relay-tunnel@127.0.0.1 & tunnel=$!
sleep 8; relay-admin list; [ -n "$(ss -Hltn "sport = :$port")" ]
relay-block "$port"; [ -z "$(ss -Hltn "sport = :$port")" ]; wait "$tunnel" || true

echo "### uninstall"
"$R/server/install.sh" --uninstall; [ -e /opt/relay/broker.py ]
"$R/server/install.sh" --uninstall --purge --yes; [ ! -e /etc/relay ] && [ ! -e /opt/relay ] && nginx -t
echo "### smoke test passed"
