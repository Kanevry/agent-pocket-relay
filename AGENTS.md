# Instructions for coding agents

agent-pocket-relay lets a phone reach a coding tool on the user's own computer through a server the user runs. The computer opens an outgoing SSH tunnel; the server decides who may connect and joins the two sides.

## Never without asking the user first

- Anything that costs money: servers, domains, larger plans.
- DNS or firewall changes, on any machine.
- Publishing anything: repositories, issues, logs, screenshots.
- `install.sh --yes`, `--uninstall` or `--purge`. Show the plan first.
- Switching to `PROFILE=websocket`. The tool must have its own login.

**Never print, store, log or send** one-time codes, pairing codes, QR codes, secret addresses (`wss://.../r/...`), tokens or private keys. The user runs `relay-admin invite`, `pocket-relay on` and `pocket-relay pair` in their own terminal. Do not read the client's saved `address` file.

Never switch off host key or certificate checks to make an error go away.

## Map

| Path | What it is |
|---|---|
| `server/install.sh` | Plan, install, check, uninstall |
| `server/config.example.env` | Settings, with comments |
| `server/gateway/broker.py` | Secret address to computer, first-message check |
| `server/gateway/enroll.py` | Who may connect a computer: GitLab or one-time code |
| `server/gateway/pages.py` | What the browser shows meanwhile, and the strict check of name, colours and logo |
| `server/gateway/relay-admin` | Operator commands: list, invite, block, unblock |
| `server/gateway/relay-keys` | Tells sshd which key may open which port |
| `server/templates/` | nginx, sshd and systemd files |
| `client/linux/`, `client/macos/` | Clients for the computer. The commands differ slightly, see the top of each script |
| `tests/` | Tests, Python standard library only |
| `docs/` | Details and background |

## Set it up

Run each check. If the result differs, stop and fix that first.

### 1. Server and name

Ask for the server, the domain and the choice between `code` and `gitlab`. The server needs Ubuntu 24.04 and free ports 80 and 443.

- Check: `getent ahosts relay.example.org` on the server shows its public address.
- If not: ask the user to set the DNS record, then wait for it.

### 2. Configure and plan

```bash
cd server && cp config.example.env config.env   # then set DOMAIN
sudo ./install.sh
```

- Expect: a plan, ending in `Nothing changed. Add --yes to do it.`
- `MISSING ...`: fix that line. `port 443 is used by another program`: use a separate server, do not stop the other program.

### 3. Install (after the user agrees)

```bash
sudo ./install.sh --yes
sudo ./install.sh --check
```

- Expect: only `ok` lines. A `note` about the host CA key is advice, not an error.
- `no certificate`: DNS or port 80. Ask before changing either, then run the command again. Repeating it is safe.
- From another device: `curl https://relay.example.org/a/health` prints `ok`. If it only works on the server, look at the firewall.

### 4. Connect the computer

Linux needs systemd, `python3`, `ssh`, and `qrencode` for Orca. The steps below show Linux. On a Mac use `client/macos`: `phone` instead of `pair`, `port N` instead of `--local-port=N`, and `setup DOMAIN websocket` if the gateway has `PROFILE=websocket`.

```bash
cd client/linux && ./pocket-relay setup relay.example.org
```

- Check: the `Host CA` fingerprint equals the one from `sudo relay-admin client-config` on the server. If not, stop and tell the user.

Now the **user** runs `./pocket-relay on`, and `sudo relay-admin invite` on the server when asked for a code. For `PROFILE=websocket`, add `--local-port=N`.

- Check: `./pocket-relay status` shows `reachable`, `Enrolled: yes` and `Tunnel: active`; `sudo relay-admin list` on the server shows `connected`.
- `active` but not `connected`: read the last lines of `status`.

### 5. Pair the phone

The **user** runs `./pocket-relay pair`, scans the code, and presses Enter once the computer appears in the app.

- Check: phone on mobile data, Wi-Fi off, a session opens.

### 6. Test the block

With the phone connected, run `sudo relay-block PORT` on the server.

- Expect: `blocked: PORT … Checked: nothing is connected`, and the phone loses its connection within seconds.
- Then `sudo relay-admin unblock PORT`. The computer reconnects by itself.

## Change a setting

Edit `server/config.env`, run `sudo ./install.sh` to see the plan, then `--yes` and `--check`. Unknown settings are refused. Do not edit files in `/etc/relay` or `/opt/relay`; the next run replaces them.

## Run the tests

```bash
for t in tests/test_*.py; do python3 "$t" || echo "FAILED: $t"; done
for t in tests/test_*.sh; do "$t" || echo "FAILED: $t"; done
```

Each file ends with `N of N passed` and knows how many checks it must have; adapt that number when you add one. `test_end_to_end.py` needs nginx and sshd and otherwise prints `SKIPPED`, which is not a pass. Run it on Linux: the operator commands use `ss`.

## Common traps

- **It works on this computer** proves nothing about the phone. Check from a second device.
- **404 in a browser** is normal. Only WebSocket connections to a valid secret address get through.
- **503 on the phone:** the address is right, but the tunnel is down.
- **Close code 4001:** the app speaks a different protocol version. Read the reason, update the app or the gateway. Do not bypass the check by switching profile.
- **Everybody is out at once:** the enrolment service or GitLab is down. See `journalctl -u relay-enroll`. Access closes on purpose.
- **Away from home it fails, at home it works:** the phone was paired again over LAN. Pair through the gateway again.
- **Tunnel stops after logout:** the user may want `loginctl enable-linger`.
