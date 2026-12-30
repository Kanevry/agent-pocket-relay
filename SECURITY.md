# Security

This project opens a way to a shell on your computer. Read the [threat model](docs/threat-model.md) before you use it.

**Reporting a vulnerability:** please use *Security, Report a vulnerability* on GitHub, not a public issue. Describe what an attacker gains and how to reproduce it. Leave out real addresses, codes, tokens and names. This is a small project without a guaranteed response time.

Vulnerabilities in Orca itself belong to [its makers](https://github.com/stablyai/orca), not here.

**Supported version:** the latest one.

**Before you publish logs or screenshots**, remove secret addresses (`wss://…/r/…`), QR codes, one-time codes, tokens, IP addresses and names. Did a pairing code or an address get out? Run `pocket-relay off`, remove unknown devices in your tool, then create a new code. On a Mac, `pocket-relay new-address` also changes the address.
