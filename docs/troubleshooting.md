# Troubleshooting

Start with `sudo ./install.sh --check` on the gateway and `pocket-relay status` on the computer.

## The two classics

**It worked, and now it only works at home.** The computer was paired again over LAN. In the Orca app that *replaces* the other route. Pair again through the gateway: `pocket-relay pair`.

**"I tested it from my computer and it works."** That proves nothing. A computer reaches itself even if every other device is blocked. Test from a second device, best with the phone on mobile data and Wi-Fi off.

## Phone

| Symptom | Cause | What to do |
|---|---|---|
| "Couldn't pair" | The app does not say whether the address or the code is the problem | First `pocket-relay status`. If all is well, a new code: `pocket-relay pair` |
| Code refused although it is new | Already used, replaced, or the window was closed too early | Scan while the window is open, close it afterwards |
| No new computer appears | The phone knew this computer already. The entry was updated. | Open the existing entry |
| Suddenly unreachable | The computer is asleep | Keep it awake |
| Not back after the gateway was restarted | Seen once with the iPhone app: not reconnected after 24 seconds. Cause unknown. | Close and reopen the app |

## What the gateway answers

| Answer | Meaning |
|---|---|
| 404 in the browser | Normal. Only WebSocket connections to a valid secret address get through. |
| 404 for the phone | Address unknown, expired or blocked, too many connections, or the lists are unusable (then it affects everybody) |
| 503 | The address is right, but there is no tunnel. Or too many attempts from one address: wait a minute. |
| 502 | `relay-broker` or `relay-enroll` is not running, or the tool behind the tunnel is not |
| closed 4001, "Please update the Orca app" | Old protocol version |
| closed 4001, "update the gateway" | The app is newer than the gateway, see the next section |

## After an app update nobody gets in

Two checks can be the reason. If phones connect and are cut right away, and the counter `cut: forbidden message` in `journalctl -u relay-broker` rises, Orca has changed its message format: this project needs an update, there is no setting for it. Otherwise it is the first message:

The gateway checks Orca's first message strictly. If the app adds a field, phones are closed with 4001 and `journalctl -u relay-broker` says: `hello rejected, unknown fields: <names>`.

1. Look for a newer version of this project.
2. Otherwise look up the field in Orca's source. If it does not change how the connection is secured, add its name to `HELLO_EXTRA_FIELDS` and run `sudo ./install.sh --yes`.

On a Mac the client checks the first message too, and `HELLO_EXTRA_FIELDS` does not change that: there, a new field or a new cipher needs a newer client. `pocket-relay status` says so if an app was refused for this reason.

Do not switch to `PROFILE=websocket` for this. That turns off the whole check.

## Tunnel

`pocket-relay status` shows the last message of ssh.

| Message | Meaning |
|---|---|
| `Permission denied` | Enrolment expired, blocked, or GitLab has not confirmed the person yet. `sudo relay-admin list` shows which. `on` (macOS) or `on --renew` (Linux) enrols again; the phone stays paired. |
| `Permission denied` for every computer | `journalctl -u relay-sshd` says `Unsafe AuthorizedKeysCommand`: others can write to `/opt`. `sudo chmod 755 /opt`, then `sudo server/install.sh --check`. |
| `Host key verification failed` | The gateway has a host key your CA did not sign: rebuilt without the old CA, or somebody is in between. Compare with `sudo relay-admin client-config`. Never switch the check off. |
| `remote port forwarding failed` | The old tunnel still holds the port, for up to 90 seconds. It solves itself. |
| Timeout | Network or gateway. Try `https://<gateway>/a/health`. |
| Connected, but the phone gets nothing | The tool is not running, or uses another port than the tunnel. Start it, then `pocket-relay on`. On a Mac, `status` says so if Orca moved to another port. |
| `runs without the filter` (macOS) | A tunnel of an older client. `pocket-relay on` replaces it. |

## Everybody at once

| Symptom | Cause |
|---|---|
| All out, GitLab was down for a while | `GRACE_MINUTES` is over. They return by themselves once GitLab answers. |
| All out, GitLab is fine | The group access token has expired or lost access to the group: [renew it](operations.md#renew-the-gitlab-token) |
| All out, about 3 minutes after an incident | `relay-enroll` is down. The lists run out on purpose. See `journalctl -u relay-enroll` |
| All out briefly after `relay-enroll` was restarted | Normal: nobody is valid until GitLab has answered |
| Tunnels refused after an Ubuntu upgrade | Run `sudo ./install.sh --yes` once: newer OpenSSH counts all computers as one address |
| Only in one office, only sometimes | Many devices behind one address: raise `PHONES_PER_IP` and `TUNNELS_PER_IP` |

## Enrolling

| Message | Meaning |
|---|---|
| `blocked by the operator` | The person is blocked, with all their computers. See [lost computer](operations.md#lost-computer-or-a-person-leaves). |
| `no longer a member` | Removed from the group since signing in |
| "Please switch on two-factor authentication" although it is on | GitLab did not deliver the field, or the application lacks the scope `read_user` |
| Everybody has to enrol again | `AUTH_MODE` or `GITLAB_URL` was changed |
| This enrolment has expired, in the browser | 10 minutes are over, or the link was used already. Start again on the computer. |

**The page looks plain although there is a logo:** `sudo ./install.sh --check` says what is wrong with the files in `/etc/relay/branding`. After a correction: `sudo systemctl restart relay-enroll`.

**"This relay is not set up completely":** the GitLab application lacks a scope. It needs `openid` and `read_user`, see [GitLab](configuration.md#gitlab).

**"GitLab did not answer":** the account is not refused. GitLab was silent when the gateway asked. Try again in a few minutes, and look at `journalctl -u relay-enroll`.

## Installer

| Message | What to do |
|---|---|
| `NOT FINISHED` | Services may still run with the old settings. Fix the cause named above it, then `--yes` again. |
| `no certificate` | DNS must point to this server and port 80 must be open from everywhere. Then run it again. |
| `port 443 is used by another program` | Use a server of its own. The gateway needs the whole port. |
| `nginx rejects the configuration` | The previous configuration is back. The lines above say why; often it is another site on the same server. |
