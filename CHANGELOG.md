# Changelog

## 0.2.1 (2027-01-01)

- The installer replaces files in two steps. A full disk or an interruption no longer leaves half of a new version behind; if the disk is full, it stops before anything is replaced and says so
- After a restart of `relay-enroll`, people are valid again as soon as GitLab has answered, not up to 15 seconds later
- The GitLab token is replaced in the same way. An empty token file, left behind by a full disk, is replaced at the next run
- If the GitLab application lacks the scope `read_user`, page and log say so
- Computers blocked by the operator no longer count towards `MACHINES_PER_PERSON`
- A renewal no longer uses up a port number, and a refusal because of the limit no longer leaves the database locked
- `relay-block` and the enforcer no longer wait for an `ss` or `ps` that hangs, and trouble with one tunnel no longer protects the others
- `relay-admin unblock` names the other computers of that person that are valid
- The logo on the sign-in pages is larger on phones
- The tests remove their temporary files and end what they started. They only ever delete a directory that they made themselves
- Please do not run the macOS tests of 0.1.0 and 0.2.0 any more. If a stand-in for a system command cannot be written there, for example because the disk is full, the real command may run instead, and a relay connection that is set up on that Mac could be cut. From this version on, the tests use an invented name for the job and stop before anything is started if a stand-in is missing

## 0.2.0 (2026-12-31)

- New pages for signing in: English and German, light and dark, a button that copies the code. The policy against scripts is as strict as before; only the page with the code allows one fixed script, by its hash
- Optional name, colours, contact and logo of the operator in `/etc/relay/branding`, checked strictly. If something is wrong with them, the page stays neutral and enrolment goes on
- The page names the real reason of a refusal: "GitLab did not answer" is no longer shown as "not enabled", and a missing second factor is named first
- What has been tried for real since 0.1.0, and what is still untested
- Threat model: the older protocol is ruled out with `orca`, not with `websocket`
- Operations: only with `AUTH_MODE=gitlab` does a restart of `relay-enroll` cut everybody

## 0.1.0 (2026-12-30)

First version. **Early.** An earlier build of this design was tried on two small Ubuntu VMs, with one Mac and one iPhone (Orca 1.4.328, iPhone app 0.0.84). The code in this repository was rewritten since then and is covered by automated tests on one machine. The installer runs on a fresh Ubuntu 24.04 machine in CI. When this version was tagged, it had not yet been used on a server that stays in use.

- Gateway for Ubuntu 24.04: `install.sh` with plan, `--check` and `--uninstall`
- Enrolment through a GitLab group or with one-time codes
- Profiles `orca` (checks the pairing protocol) and `websocket` (does not check content)
- Host keys signed by an SSH CA, blocking per computer, lists that expire by themselves
- Changes after a second reading of the code: a block also covers key and person; membership is checked again when a code is typed; people are bound to their identity provider; an unfinished installation is remembered and reported; after the first message only the encrypted v2 format passes; clients only accept addresses of their own gateway
- Linux client: reconnects after 20 seconds every time. Before, the pause grew to five minutes over the life of the service
- A block takes the person with all their computers, also one enrolled after signing off (stolen laptop), checks that nothing is connected, and otherwise ends with an error
- After a change of `AUTH_MODE` or `GITLAB_URL`, only an exact match counts as the same GitLab, and people can enrol again with the same computer
- macOS client: the profile is chosen on the computer (`setup DOMAIN websocket`), the gateway cannot switch the filter off. With `websocket`, ports of Orca are refused
- macOS client: with Orca, the tunnel leads to a filter on the computer that checks the same as the gateway. Port, address and request from the gateway are checked, `off` only says "disconnected" once everything has ended, and a changed port of Orca is noticed
- Clients say so if Orca does not confirm that the pairing code was replaced
- Backup instructions corrected: `relay.db` alone is not a backup
- With GitLab, accounts without a second factor and external accounts are refused by default (`REQUIRE_2FA`, `DENY_EXTERNAL`). The GitLab application needs the scope `read_user` for that
- Linux client: says at every start that it has no message filter of its own
- Clients for macOS (command line and app, not signed) and Linux (systemd user service)
