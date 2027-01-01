# Configuration

One file, `server/config.env`: `KEY=value`, no quotes, no spaces. It is read, never executed, and unknown keys are refused. After a change, `sudo ./install.sh` shows the difference and `--yes` applies it.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `DOMAIN` | required | Public name. A new name means a new certificate, and every computer has to be set up again. |
| `PROFILE` | `orca` | `orca` checks the first message and admits only the current pairing protocol. `websocket` passes connections on **without checking content**, always to the path `/`; [the tool itself must authenticate its users](threat-model.md#profiles). |
| `AUTH_MODE` | `code` | `code`: one-time codes from `relay-admin invite`. `gitlab`: members of a GitLab group. |
| `GITLAB_URL` | | `https://` address of your GitLab, without `/api` |
| `GITLAB_CLIENT_ID` | | ID of the OAuth application, see below |
| `GITLAB_GROUP` | | Full path of the group. Only **direct**, active members count, never inherited ones. |
| `GITLAB_TOKEN_FILE` | | File on the server with the group access token. Copied to `/etc/relay/gitlab-token`; you can delete the original. |
| `REQUIRE_2FA` | `yes` with `gitlab` | At every sign-in, GitLab must confirm that the account has two-factor authentication. Only an explicit `no` switches it off, and the installer warns. Only mode `gitlab`. |
| `DENY_EXTERNAL` | `yes` with `gitlab` | Refuses accounts that GitLab marks as external. Off only with `no`, as above. |
| `VALID_HOURS` | `720` | How long an enrolment lasts (1 to 8760). Applies to new enrolments and renewals. |
| `CHECK_SECONDS` | `60` | How often GitLab is asked who is still a member. Larger: removal takes effect later. |
| `GRACE_MINUTES` | `30` | How long people stay connected while GitLab does not answer. |
| `RETENTION_DAYS` | `30` | When ended enrolments are deleted. |
| `MACHINES_PER_PERSON` | `5` | Computers per person at the same time. Computers blocked by the operator do not count. |
| `PHONES_PER_MACHINE` | `10` | Connections per computer at the same time. One phone may use several. |
| `PHONES_PER_IP`, `TUNNELS_PER_IP` | `50` each | Connections per public address. An office usually shares one: raise both above the number of its phones and computers. |
| `HELLO_EXTRA_FIELDS` | empty | Fields the Orca app may send in its first message in addition to the known ones, separated by commas. See [troubleshooting](troubleshooting.md#after-an-app-update-nobody-gets-in). |
| `ACME_EMAIL` | empty | Contact address for Let's Encrypt. |
| `TLS_CERT`, `TLS_KEY` | empty | Your own certificate instead of Let's Encrypt, absolute paths. Phones must trust it. Reload nginx yourself after a renewal. |

Fixed on purpose: lists expire after 3 minutes, enforcer and broker check every 3 seconds, an enrolment has 10 minutes and 5 attempts, codes from `invite` are valid once and for 10 minutes.

**Changing `AUTH_MODE` or `GITLAB_URL`** puts every computer out: people are stored together with where they come from. Everybody enrols again and pairs the phone again: port and address are new. A blocked computer stays blocked, but **a block on a person does not survive the change**, because the gateway cannot know that it is the same person.

## GitLab

1. **Group.** Create one just for this, for example `example/relay`, and add people directly. Require two-factor authentication there. The gateway checks it at sign-in as well (`REQUIRE_2FA`), because GitLab may let new accounts postpone it.
2. **Application.** An OAuth application in GitLab: redirect URI `https://relay.example.org/a/callback`, **not** confidential, scopes `openid` and `read_user`. (`openid` alone is enough only if both `REQUIRE_2FA` and `DENY_EXTERNAL` are `no`.) Its ID goes into `GITLAB_CLIENT_ID`. There is no secret, the gateway uses PKCE.
   With `read_user` the gateway asks GitLab once about the account and revokes the personal token right away. If GitLab leaves out one of the fields, the sign-in is refused.
3. **Token.** A group access token of the same group, role Guest, scope `read_api`. Write it into a file only root can read. **It expires**, and then everybody is out after `GRACE_MINUTES`. Put the date into your calendar, see [renewing it](operations.md#renew-the-gitlab-token).

Other identity providers, GitHub for example, are not supported yet.

## Your own name, colours and logo

Optional, only for the pages people see while they sign in with GitLab. Two files in `/etc/relay/branding`, each may be missing:

```bash
sudo install -d -m 755 /etc/relay/branding
sudo install -m 644 branding.json logo.svg /etc/relay/branding/
sudo ./install.sh --check               # says "branding: accepted", or in a note what is wrong
sudo systemctl restart relay-enroll     # may cut everybody for up to about 20 seconds
```

```json
{
  "name": "Example Relay",
  "background": "#ffffff", "text": "#1c1c1e", "accent": "#0b57d0", "accent_text": "#ffffff",
  "background_dark": "#161618", "text_dark": "#f2f2f4", "accent_dark": "#0b57d0", "accent_dark_text": "#ffffff",
  "contact": {"en": "Ask the team on the second floor.", "de": "Frag das Team im zweiten Stock."}
}
```

- **Colours:** all eight or none, as `#rrggbb`. Text needs a contrast of at least 4.5. `logo_color` and `logo_color_dark` are optional.
- **Logo:** an SVG of at most 20 KB made of plain shapes (`path`, `rect`, `circle`, `ellipse`, `polygon`, `g`), with a `viewBox`. No text, gradients, styles or links. Shapes without a `fill` take `logo_color`, `currentColor` is the colour of the text.
- **If anything is wrong,** the page stays neutral, the reason is in `journalctl -u relay-enroll`, and people can still enrol.
- Name and logo are visible to everybody who opens a page under `/a/`, also without an account.
- The warnings and the code cannot be changed. The language follows the browser: German or English.

## nginx capacity

A phone and a tunnel each take several of nginx's connections. Ubuntu's stock limit (`worker_connections 768` per worker) is enough for a small group. For many users raise it in `/etc/nginx/nginx.conf`; the installer does not touch that file.

## Client

| | macOS | Linux |
|---|---|---|
| Files | `~/Library/Application Support/pocket-relay` | `~/.config/pocket-relay` |
| Service | LaunchAgent `local.pocket-relay` | user unit `pocket-relay.service` |
| Profile | `setup DOMAIN` for Orca, `setup DOMAIN websocket` for others. Has to match the gateway | taken from the gateway |
| Port of the tool | Orca: found automatically. Others: `pocket-relay port N`, not a port of Orca | `pocket-relay on --local-port=N`, default 6768 with Orca |
| Orca in an unusual place | `ORCA_CLI_COMMAND=/path/to/cli` | the same |
