# Operations

All commands run on the gateway unless noted. `cd` into `server/` of this repository first.

| I want to … | |
|---|---|
| know whether it works | `sudo ./install.sh --check` |
| see who is connected | `sudo relay-admin list` |
| let a computer in (mode `code`) | `sudo relay-admin invite [NAME]` |
| cut off a person with all their computers | `sudo relay-block PORT` (any of their ports) |
| change a setting or update | [below](#change-a-setting-or-update) |

States in `list`: `connected`, `offline` (valid, no tunnel), `on hold` (GitLab has not confirmed the person yet, or the lists are not current), `expired`, `no member`, `signed off`, `blocked`.

## Lost phone

1. On the computer: `pocket-relay off`. Nothing gets through any more.
2. In Orca under *Settings, Mobile*: remove the device. **A new QR code does not lock out a phone that is already paired.**
3. `pocket-relay on` again. If somebody may have seen the address, on a Mac: `pocket-relay new-address`.

No access to the computer? `sudo relay-block PORT` on the gateway. That cuts off all computers of its person, see below.

## Lost computer, or a person leaves

1. Mode `gitlab`: remove the person from the group. All their computers are cut off after about a minute.
2. `sudo relay-block PORT` with any port of that person, an old one is fine. It cuts off **all their computers** and keeps them from enrolling, then checks that nothing is connected any more.
   **Read what it says.** Only `blocked: … Checked: nothing is connected` is success. `NOT DONE` or `NOBODY WAS BLOCKED` is an error (exit code 1): do what the message says, or pull the emergency brake.
3. Somebody who stays: once their GitLab sessions are ended and the password is changed, `sudo systemctl restart relay-enroll`, then `sudo relay-admin unblock PORT --person-only`. They may enrol a new computer; all blocked ones stay blocked. With `AUTH_MODE=gitlab`, the restart voids codes that are still open and may cut everybody for a moment, up to about 20 seconds. Codes from `invite` survive it, for 10 minutes at most: in mode `code`, wait that long instead. Take back each of their other computers with `sudo relay-admin unblock PORT`, after looking at `relay-admin list`: is there one they do not know?

The port that was named is blocked even if the database is damaged. The person's other computers are found through the database.
In mode `code`, a person is the name you gave with `invite`. Without a name everybody is `owner`, and a block takes them all.

**Emergency brake for everybody:** `sudo systemctl stop relay-sshd relay-broker`

## Renew the GitLab token

Create the new token, then:

```bash
sudo sh -c 'umask 077; cat > /etc/relay/gitlab-token'   # paste the token, press Enter, then Ctrl-D
sudo systemctl restart relay-enroll
sudo relay-admin list                                   # after a minute: nobody "on hold"
```

Revoke the old one afterwards.

## Change a setting or update

```bash
git pull                      # for an update; read CHANGELOG.md
sudo ./install.sh             # shows which files would change
sudo ./install.sh --yes && sudo ./install.sh --check
```

Only services whose files changed are restarted. **If a run stops with `NOT FINISHED`**, services may still use the old settings: fix the cause and run it again, it then restarts all of them. `--check` reports this state too. If it says `STOPPED before any file of the gateway was replaced`, for example because the disk is full, the gateway runs on with the old version. Restarting `relay-broker` cuts phones, restarting `relay-sshd` cuts tunnels; tunnels come back by themselves. After an upgrade of Ubuntu, run it once as well: newer versions of OpenSSH need one more line, which the installer adds.

## Move the host CA off the server

Computers trust every host key signed by `/etc/relay/ssh/host_ca`. The gateway only needs that file to sign a new key.

1. `sudo cat /etc/relay/ssh/host_ca` and store it in a password manager or offline.
2. Check the copy: `ssh-keygen -lf <copy>` shows the same fingerprint as `sudo relay-admin client-config`.
3. Only then delete `/etc/relay/ssh/host_ca`. Keep `host_ca.pub`.

Losing it means setting up every computer again at the next key change.

## Replace the host key

If the key may have been copied, or before its certificate ends after 10 years:

```bash
sudo relay-admin rotate-host-key /path/to/host_ca
```

Computers accept the new key without any change. An SSH CA cannot recall the old key by itself. If it was really stolen, create a new CA as well and set up the computers again.

## Rebuild on a new server

1. Copy `host_ca` and `host_ca.pub` to `/etc/relay/ssh/` on the new server (owner root; mode 600 for `host_ca`, 644 for `host_ca.pub`) **before** the first `install.sh --yes`.
2. Point DNS to the new server before installing, otherwise there is no certificate.
3. To keep enrolments **and blocks on people**: stop `relay-enroll` on both servers, copy all of `/var/lib/relay/relay.db*` (owner `relay`) and the files in `/etc/relay/blocked/`, start `relay-enroll` on the new one. `relay.db` alone is not enough: recent entries are in `relay.db-wal`.

Without step 3 every computer enrols again and every phone is paired again. This procedure has not been rehearsed yet.

## Watch it

From another machine, every few minutes: `https://<gateway>/a/health` answers `ok`. That covers DNS, certificate, nginx and enrolment, but not the tunnels. Also useful: expiry of the certificate, expiry of the GitLab token, and these lines in `journalctl -u relay-broker -u relay-enroll`:

- `hello rejected, unknown fields`: an app update needs a [look](troubleshooting.md#after-an-app-update-nobody-gets-in)
- `no usable answer from the identity provider`: after `GRACE_MINUTES` nobody gets in

## Back up

Without `relay.db` everybody enrols again and **all blocks lose their meaning**: port numbers start again, so old markers in `/etc/relay/blocked` would hit the wrong computers. Keep both together, or empty both. The service stops for a second. With `AUTH_MODE=gitlab`, the list of valid computers is empty after every restart of `relay-enroll` until GitLab has answered. If that takes longer than about three seconds, **all tunnels and phones are cut**. Computers come back by themselves, up to 20 seconds later. Pick a quiet moment:

```bash
sudo sh -c 'umask 077; systemctl stop relay-enroll; tar -C / -czf /root/relay-backup.tar.gz var/lib/relay etc/relay; systemctl start relay-enroll'
```

Copy whole directories, never `relay.db` alone: SQLite keeps recent entries in `relay.db-wal`. The backup contains names, private keys and the GitLab token. Old lists in it have expired by themselves.

To restore, move the current state away first, otherwise a newer `relay.db-wal` survives and mixes with the old database:

```bash
sudo sh -c 'set -e; umask 077; tar -tzf /root/relay-backup.tar.gz >/dev/null; systemctl stop relay-enroll
old=/root/relay-before-$(date +%Y%m%d-%H%M%S); mkdir "$old"; mv /var/lib/relay/relay.db* /etc/relay/blocked "$old"/
tar -C / -xzpf /root/relay-backup.tar.gz; systemctl start relay-enroll'
```

It stops at the first error. Then `relay-enroll` may stay stopped and nobody gets in: look into `/root/relay-before-…`, fix the cause, and start it again.

## Uninstall

```bash
sudo ./install.sh --uninstall                 # shows what would go
sudo ./install.sh --uninstall --yes           # keeps enrolments, host CA, token
sudo ./install.sh --uninstall --purge --yes   # those as well
```

Packages and the certificate stay. On each computer: `pocket-relay remove`, best before uninstalling the server. Then delete the DNS record, and the GitLab application and token.
