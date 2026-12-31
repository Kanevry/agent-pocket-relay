# Threat model

## What is at stake

**A paired phone has a full shell on your computer**, with your user's rights. So has anybody who gets hold of a valid pairing code and can reach the address in it. Everything else follows from that.

## Who can do what

| Attacker | Stopped by | What remains |
|---|---|---|
| Somebody on the internet | Only 443 and 80 are open. Without a path of 256 random bits: 404. Limits per address. | Denial of service |
| Somebody on the network path | TLS. With Orca, end-to-end encryption inside it as well. | Sees that you use the gateway |
| Somebody with the secret address | The login of the tool: pairing with Orca. | Can reach the tool's login |
| Somebody with a pairing code | The client replaces it: when the window closes, after two minutes at the latest (macOS), or after Enter (Linux). | Until then, whoever scans it gets in |
| Another enrolled computer | sshd allows one port per key: no other port, no shell, no connection to other services. | Shares the gateway's capacity |
| Somebody who sends you an enrolment link | The code has to be typed at the computer that asked. The page names that computer. | People who pass on codes |
| Somebody who left your GitLab group | Checked every minute and again when a code is typed. Open connections are cut, open codes are void. | About a minute; up to `GRACE_MINUTES` if GitLab is down |
| Whoever holds a stolen computer, once you block it | The block takes the person: all their computers and keys, also one enrolled after signing off. The command checks that nothing is connected and otherwise ends with an error. | The time until you block. Entries older than `RETENTION_DAYS` are gone, an old port then leads to nobody; the command says so |
| Whoever takes over the gateway | See the next section. | See the next section |

## If the gateway is compromised

The gateway sees **metadata**: people, computer names, IP addresses, times, amounts of data. With `PROFILE=orca` it does not see content, because app and desktop encrypt between them with a key that travels in the QR code, not through the gateway. With `PROFILE=websocket` it sees everything the tool does not encrypt itself.

A compromised gateway can cut connections, enrol further computers and reach the tool's port on every connected computer. The client asks ssh to forward exactly one local port, so the gateway should not reach anything else. We tried that once by hand with the Linux client (it is not one of the automated tests): a gateway with the real host key reached that one port, and 15 other attempts (other ports and addresses, sockets, shell, agent, X11, tunnel device) were refused. The macOS client has not been tested this way yet.

**With the Linux client, nothing on that one port stands between a compromised gateway and your tool.** The checks of the `orca` profile run on the gateway, so whoever controls it can leave them out, and the Linux client has no filter of its own. Use it only with a gateway you run and trust yourself. The macOS client checks the messages to Orca once more on the Mac, see [Profiles](#profiles). With `websocket`, neither client does.

The private key of the host CA is on the gateway after installation. Whoever copies it can pretend to be your gateway for as long as computers trust that CA. [Move it away](operations.md#move-the-host-ca-off-the-server).

## Profiles

| | `orca` | `websocket` |
|---|---|---|
| Tunnel, enrolment, secret address, block, limits | yes | yes |
| First message checked, only the current protocol version | yes | **no** |
| Later messages must have the structure of an encrypted v2 message | yes | **no** |
| Who authenticates the phone | Orca, by pairing | **your tool, alone** |

With `websocket`, the secret address is the only thing between the internet and the login of your tool. Addresses end up in histories, screenshots and logs of other programs. **Never use this profile for a tool without a login of its own.**

Why only the current protocol version with `orca`: it ties every message to one session, the older one does so less strictly. After the first message, the start of every further one is checked for the fixed bytes of the encrypted format before any of it is passed on. That proves the shape, not that the content is genuine; Orca checks that itself. If Orca changes the format, the gateway disconnects. It opens nothing.

On a Mac, the client checks the same once more: its tunnel does not lead to Orca but to a small filter (`client/macos/filter.pl`), which starts ssh itself. The computer decides whether there is a filter, not the gateway: `websocket` has to be chosen at `setup`, and then a port of Orca is refused. One gap remains with `websocket`: while Orca is closed, the client only knows its usual ports, 6768 to 6799. If Orca last used another one and you enter exactly that, the tunnel leads to Orca without the filter until you next run `on` or `phone` with Orca open; `status` warns. With `orca`, even a gateway that was taken over cannot use the older protocol there. The Linux client has no such filter yet. The filter proves the shape of messages, not who sends them. Besides the automated tests with stand-ins, we tried it once with a real Orca: messages in the older protocol or in the wrong format, sent from the gateway past its own checks, were refused on the Mac. When we killed the filter, it came back by itself, and the older protocol still did not get through.

On your own network, without a gateway in between, Orca decides for itself. For the most careful start, pair the phone for the first time on a network you trust, then once more through the gateway.

## The pages in the browser

Nothing is loaded from anywhere, and the browser is told to refuse scripts. The only exception is the page with the code: it allows one fixed script for the copy button, by its hash. The script is the same for everybody and contains no value.

**The code is what a phisher wants:** somebody sends you a link for *their* computer and asks for the code you see. A copy button makes passing it on a little easier than typing eight digits. That is why the warning stands directly above the button, and the code works once, for ten minutes at most, and only together with the request it belongs to. It does not stop somebody who ignores both warnings.

## Known limits

- **One server.** If it is down, nobody gets in from outside. Work at the desk goes on.
- **No second factor of its own.** Mode `gitlab` asks GitLab for it (`REQUIRE_2FA`, `DENY_EXTERNAL`, both on by default), but only at each sign-in, not afterwards. Mode `code` checks neither.
- **Mode `code` never asks again.** There is no identity provider to notice that somebody left. Access ends through expiry (`VALID_HOURS`) or a block.
- **A block needs the database to recognise the person.** If `relay.db` is lost, port numbers start again at 20101: old markers in `/etc/relay/blocked` then hit whoever gets that port next, and the blocked key can enrol again. Start with both empty, or [restore both](operations.md#back-up). Also after a change of `AUTH_MODE` or `GITLAB_URL`, the person could enrol again with a new key. In both cases, remove them from the group as well.
- **Enrolment can be crowded out.** There are 200 places for enrolments in progress, 10 minutes each. One address can take about a third of them, several addresses together all. Computers that are already enrolled are not affected.
- **The clock matters.** Lists that claim to be valid for more than 10 minutes are refused. A clock that jumps far ahead ends enrolments, and deletes them after `RETENTION_DAYS`.
- **Push notifications** of the Orca app go through Orca's makers, not through this gateway. They process title and text.
- **Local processes.** While a pairing code is created, the secret address is briefly visible in the process list of your own computer, because Orca's CLI takes it as an argument.
- **Local firewall.** After the first pairing Orca listens on all interfaces of your computer. The tunnel only uses `127.0.0.1`. If you do not need access from your local network, let your firewall refuse incoming connections for it. We expect that to work on macOS, but have not measured it.
- **Load.** Not measured beyond a handful of connections.
- **Not reviewed** by an independent security specialist.

## Data the gateway keeps

`relay.db`: GitLab user number and name (or the name you gave with `invite`), computer name, public key, hash of the address, start and end. Deleted `RETENTION_DAYS` after the end, also after signing off; blocked entries stay. Logs contain counts, port numbers and sshd's messages with key fingerprints, but no secret addresses and no IP addresses of phones or computers. If you host this for other people, tell them.
