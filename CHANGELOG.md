# Changelog

## 0.1.0 (unreleased)

First version. **Early.** An earlier build of this design was tried on two small Ubuntu VMs, with one Mac and one iPhone (Orca 1.4.328, iPhone app 0.0.84). The code in this repository was rewritten since then and is covered by automated tests on one machine. The installer has not run on a real server yet.

- Gateway for Ubuntu 24.04: `install.sh` with plan, `--check` and `--uninstall`
- Enrolment through a GitLab group or with one-time codes
- Profiles `orca` (checks the pairing protocol) and `websocket` (does not check content)
- Host keys signed by an SSH CA, blocking per computer, lists that expire by themselves
- Changes after a second reading of the code: a block also covers key and person; membership is checked again when a code is typed; people are bound to their identity provider; an unfinished installation is remembered and reported; after the first message only the encrypted v2 format passes; clients only accept addresses of their own gateway
- Optional for GitLab: `REQUIRE_2FA` and `DENY_EXTERNAL`
- Clients for macOS (command line and app, not signed) and Linux (systemd user service)
