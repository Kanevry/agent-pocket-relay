<p align="center">
  <img src="assets/hero.svg" width="960" alt="Your coding agents, on your phone. A terminal on the computer and a phone show the same agent session with the same open question, joined through your server.">
</p>

**See and steer the coding agents on your own computer from your phone, through a small server you run yourself.**

agent-pocket-relay is a self-hosted relay: a WebSocket gateway plus an outgoing SSH tunnel. With [Orca](https://github.com/stablyai/orca), it lets you follow agents such as Claude Code and Codex from the regular phone app while you are away from your desk.

![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue) ![Status: early](https://img.shields.io/badge/status-early-orange) ![Unofficial](https://img.shields.io/badge/unofficial-lightgrey)

> Unofficial. Not affiliated with, endorsed or supported by Orca or its makers. "Orca" is used only to describe compatibility.

## Why

Your coding agents run on your computer. You leave the desk, an agent finishes or asks a question, and it waits until you are back. The phone app works on your home Wi-Fi, but not on the train. You would like remote access without a third-party relay, a VPN on the phone or port forwarding on the router.

- **Your own path.** Traffic passes through a server you control.
- **Nothing to open at home.** Your computer only makes an outgoing connection, over port 443.
- **You decide who gets in.** Computers join through GitLab sign-in or a one-time code. Each gets its own secret address.
- **A quick way out.** One command blocks a person with all their computers, cuts open connections within seconds, and checks that it worked.

It is made for desktop tools that run coding agents and can be controlled over WebSocket. [Orca](https://github.com/stablyai/orca) is the reference.

## How it works

<p align="center">
  <img src="assets/architecture.svg" width="960" alt="Your phone connects to your server over TLS. Your computer connects to the same server over SSH, outgoing only.">
</p>

Pairing a phone with Orca, using a one-time code:

```mermaid
sequenceDiagram
    participant P as Phone
    participant S as Your server
    participant C as Your computer
    C->>S: Register this computer's key
    Note over S: You create a one-time code
    Note over C: You type the code here
    C->>S: Send the code
    S-->>C: Secret address
    C->>S: Open SSH tunnel (outgoing)
    C-->>P: Show QR code
    P->>S: Connect to the secret address
    S->>C: Check first message, pass it on
    Note over C: Replace the QR code, the old one is dead
```

With GitLab, you sign in through the browser instead and see the code there.

## Quick start

You need a fresh Ubuntu 24.04 server, a DNS name pointing to it, and TCP ports 80 and 443 open on it. Clients are included for macOS and for Linux with systemd, not for Windows. **The Linux client has no message filter of its own:** whoever takes over the gateway can talk to your tool directly. Use it only with a gateway you run and trust yourself.

**1. Server**

```bash
git clone https://github.com/Kanevry/agent-pocket-relay.git
cd agent-pocket-relay/server
cp config.example.env config.env
nano config.env              # set DOMAIN, for example relay.example.org
sudo ./install.sh            # shows the plan, changes nothing
sudo ./install.sh --yes      # installs
sudo ./install.sh --check    # every check should say ok
```

**2. Computer** (Orca running; on Linux also `qrencode`)

```bash
git clone https://github.com/Kanevry/agent-pocket-relay.git
cd agent-pocket-relay/client/macos     # or client/linux
./pocket-relay setup relay.example.org
```

Compare the fingerprint it prints with `sudo relay-admin client-config` on the server. If they match:

```bash
./pocket-relay on            # asks for a code: run "sudo relay-admin invite" on the server
./pocket-relay status
./pocket-relay pair          # Linux: shows the QR code. On a Mac, "on" already leads there
```

**3. Phone**

In the Orca app, choose **Pair a new computer** and scan the code. When the computer appears, follow the prompt on the computer. The code is then replaced. Then turn off Wi-Fi and check that it still works.

To stop: `./pocket-relay off` on the computer, or `sudo relay-block PORT` on the server (`sudo relay-admin list` shows the port).

## Let your agent set it up

Paste this into your coding agent:

```text
Set up agent-pocket-relay for me: https://github.com/Kanevry/agent-pocket-relay
Read AGENTS.md first and follow it step by step. Run the check after each step
and stop if the result differs. Ask me before anything that costs money, changes
DNS or a firewall, or publishes something. Never print, store or send pairing
codes, one-time codes or secret addresses. I will enter those myself.
```

## How it compares

| | Vendor relay | Tailscale / Headscale | LAN only | This project |
|---|---|---|---|---|
| Works away from home | yes | yes | no | yes |
| Setup effort | **lowest** | low / medium | **lowest** | medium |
| Extra app on the phone | no | yes | no | no |
| Server to maintain | no | no / yes | no | yes |
| Who runs the middle | the vendor | Tailscale / you | nobody | you |
| Useful beyond this one tool | no | **yes** | no | no |
| Maturity | vendor supported | **widely used** | simple | early |

If the vendor relay suits you, use it. If you already run Tailscale, that is probably the better choice.

## Security in five lines

1. **A paired phone has a full shell** on your computer. Treat the QR code like a password.
2. Your server sees who connects, from where, when and how much. With Orca, app and desktop encrypt the content between them.
3. If the list of valid computers is missing, broken or more than 3 minutes old, nobody gets in.
4. Profile `orca` checks the first message. Profile `websocket` checks no content, so **your tool must authenticate its own users**.
5. It is one server and one point of failure. If it is down, remote access is down. Work at the desk goes on.

Details and limits: [threat model](docs/threat-model.md).

## What has been tested

| | |
|---|---|
| Tried for real | Version 0.1.0 with Orca: installed on an Ubuntu server that stays in use, with one Mac and one iPhone paired through it. Before that, one short trial of the macOS client against a test gateway: messages in the older protocol or in the wrong format, sent past the gateway's own checks, were refused by the filter on the Mac. Killed on purpose, it came back by itself, and the older protocol still did not get through |
| Automated tests | Broker, enrolment and the whole chain on one machine, against a fake Orca and a fake GitLab. The installer on a fresh Ubuntu 24.04 machine: install, enrol, tunnel, block, uninstall. The macOS client with stand-ins for macOS and Orca, and its filter, compared with the broker in fixed and random cases |
| Not tested yet | Weeks of continuous use, the window of the macOS app, the macOS client after sleep, after a restart of the Mac or when Orca changes its port, a malicious gateway trying to break out of the SSH connection of the macOS client, Android, Windows, many computers at once, other tools |

**T3 Code and similar tools:** the pattern is meant for them too, but they are not tested yet. Reports welcome. T3 Code already offers [its own remote access](https://github.com/pingdotgg/t3code/blob/main/docs/user/remote-access.md), including LAN, Tailscale and SSH. This gateway forwards only WebSocket connections, always to the path `/`. Tools that also need web pages or an HTTP API will not work as is.

## FAQ

**Do I need a modified app?** No. Orca's regular phone app accepts the address from the QR code.

**Do I need GitLab?** No. `AUTH_MODE=code` works without any identity provider. GitLab adds group membership, checked again every minute. Only direct members count.

**I paired over LAN and now it fails away from home. Why?** In our test, pairing over LAN replaced the other route. Run `./pocket-relay pair` (Linux) or `./pocket-relay phone` (Mac) and scan again.

**I lost my phone. What now?** Run `./pocket-relay off`, remove the phone in Orca under Settings, Mobile, then connect again. If you cannot reach the computer, block it on the server.

**Orca lists several phones and I only have one. Why?** Every pairing over a new route can leave an entry. Remove the ones you do not recognise under Settings, Mobile. If in doubt, remove all and pair once more.

**How long does access last?** 30 days by default (`VALID_HOURS`). On Linux, renew with `./pocket-relay on --renew`. The address stays the same, so the phone stays paired.

**How do I remove it?** `./pocket-relay remove` on the computer, `sudo ./install.sh --uninstall --yes` on the server.

## Contributing

Bug reports and test results with other tools are welcome. Remove addresses, codes and names from logs first. Run the [tests](AGENTS.md#run-the-tests) before a pull request. Lessons learned are in [best practices](docs/best-practices.md).

## License and author

[Apache-2.0](LICENSE). Made by [Bernhard Götzendorfer](https://gotzendorfer.at): "I built this for my own Orca setup."
