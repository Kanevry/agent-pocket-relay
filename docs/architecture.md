# Architecture

One small server (the *gateway*) joins two outgoing connections: TLS from the phone and SSH from the computer. No port is opened on the computer.

```mermaid
flowchart LR
  P["Phone app"] -->|"wss, secret path"| S
  B["Browser or client"] -->|"https, /a/"| S
  C["Client on the computer<br/>ssh -R"] -->|"SSH, outgoing"| S
  subgraph G["Gateway"]
    S["nginx :443<br/>splits TLS and SSH"] --> H["nginx :8443<br/>TLS ends here"]
    H -->|"/r/..."| R["broker :7000"]
    H -->|"/a/"| E["enrolment :7100"]
    S --> D["tunnel sshd :2222"]
    D --> T["tunnel ports<br/>20101 and up"]
    R --> T
    E -->|writes| L[("routes.json<br/>keys.json")]
    R & D -->|read| L
    F["enforcer"] -->|"reads, ends tunnels"| L
  end
  E -.->|"only AUTH_MODE=gitlab"| I["GitLab"]
  T -->|"through the tunnel"| O["Tool on the computer<br/>127.0.0.1"]
```

Inside the gateway everything except 443 and 80 listens on `127.0.0.1`.

## Parts

| Part | Job | File |
|---|---|---|
| nginx, stream | One port for TLS and SSH, because many networks only allow 443. Limits connections per address. | `templates/nginx-stream.conf` |
| nginx, https | Ends TLS. Lets through secret paths with a WebSocket upgrade, and enrolment. Everything else is 404. | `templates/nginx-https.conf` |
| broker | Maps the secret path to one tunnel port, checks messages according to `PROFILE`, cuts open connections when a route ends. | `gateway/broker.py` |
| enrolment | Ties a computer's SSH key to a person, issues path and port, writes the lists of what is valid. | `gateway/enroll.py`, its pages in `gateway/pages.py` |
| tunnel sshd | A separate sshd for one user without a shell. Asks `relay-keys` which single port a key may open. | `templates/sshd_config` |
| enforcer | Every 3 seconds: ends tunnels whose port is not valid any more. | `relay-admin enforce` |

## Life of a connection

1. **Enrol.** The client registers its public key and name. In mode `gitlab` the person signs in in a browser and sees eight digits; in mode `code` the operator creates a one-time code. The code is typed *at the computer*, so a link sent to somebody else is worthless.
2. **Lists.** Enrolment gives the computer a port and a secret path of 256 random bits. Only the hash of the path is stored.
3. **Tunnel.** The client opens `ssh -R 127.0.0.1:<port>:127.0.0.1:<tool port>`. sshd accepts exactly that port for that key.
4. **Phone.** It connects to `wss://<gateway>/r/<path>`. The broker looks up the hash and connects to the port.
5. **End.** Expiry, removal from the group or a block takes the route out of the lists. The broker cuts the phone, the enforcer cuts the tunnel, sshd refuses a new one.

## Decisions

| Decision | Reason |
|---|---|
| **Lists expire after 3 minutes** and are written every 15 seconds | If enrolment dies or hangs, access ends instead of lasting forever. Missing, broken or old always means: nobody. |
| **A block is a marker file**, checked by broker, sshd and enforcer | It works even if the database and both lists are damaged, and signing in again does not lift it. Through the database it also keeps the person from enrolling. |
| **Host keys are signed by an SSH CA** | Computers trust the CA for this one name. The server and its key can be replaced without touching any computer. |
| **A separate sshd** | Your own administrative access stays as it is. |
| **Orca's own protocol, unmodified app** | Pairing codes may carry any `wss://` address. Nothing in Orca is patched. |
| **`PROFILE=orca` admits only the current protocol version** | Orca itself still accepts an older one on direct connections. It encrypts as well, but ties messages less strictly to one session. Current apps do not need it. |
| **Python standard library, OpenSSH, nginx** | Security updates come from Ubuntu. There are no further dependencies. |

Considered and not chosen: running Orca's own relay (it needs a matching sign-in service and a setting in the desktop app; upstream [work on this](https://github.com/stablyai/orca/pull/46239) was still open in December 2026), a VPN (a second app on the phone), a patched Orca build (has to be redone with every update).
