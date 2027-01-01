# Contributing

Especially welcome: results from real installations (Ubuntu version, app version, phone), other tools with `PROFILE=websocket`, Android, and a test with a deliberately malicious gateway.

## Rules

- **Closed when in doubt.** Missing, broken or old data means: nobody gets in. Add a test for it.
- **No new dependencies** on the gateway: Python standard library, OpenSSH, nginx.
- **Claim only what was tested**, and say with what. Mark the rest as not tested.
- Never log secret addresses, codes or tokens. Use `example.org` and `192.0.2.0/24` in examples.
- `client/macos/filter.pl` and `server/gateway/broker.py` follow the same rules. Change both, or neither.
- Shell scripts in `client/macos` have to run with the bash 3.2 of macOS. `cmd | grep -q` under `pipefail` is a [race](docs/lessons-learned.md).

## Tests

They use only 127.0.0.1, temporary directories and invented people.

```bash
python3 tests/test_broker.py
python3 tests/test_pages.py         # what the browser shows, branding, the copy button
python3 tests/test_enroll.py        # about a minute
python3 tests/test_revocation.py    # who lost access stays out
python3 tests/test_end_to_end.py    # needs nginx (with stream), sshd and lsof
tests/test_tmpdir.sh               # what the other three do without a temporary directory: nothing
tests/test_install.sh
tests/test_install_run.sh           # with stand-ins for systemctl, nginx and apt
tests/test_macos_client.sh          # macOS only
/usr/bin/perl tests/test_macos_filter.pl   # the filter of the macOS client, without network
python3 tests/test_macos_filter.py  # the same verdict as the broker? Fixed and random cases
shellcheck server/install.sh client/macos/pocket-relay client/macos/build-app.sh tests/*.sh
```

`tests/install-smoke.sh` installs for real. Only on a machine you can throw away.

The macOS tests end what they started and remove their temporary files, also after a failure. `KEEP=yes tests/test_macos_client.sh` keeps the files.

## Roadmap

Not built, no dates: Windows client, further identity providers (GitHub, generic OpenID Connect), signed macOS app, a protocol check on the computer for Linux as well. Not planned: an HTTP proxy, a plug-in system.
