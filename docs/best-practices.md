# Best practices

Lessons for giving a phone access to a computer. Each has a rule, a reason and a check.

| Rule | Why | How to check |
|---|---|---|
| **Only outgoing connections from the computer** | Works behind routers and office networks. Nobody can knock on an open port. | From outside your network, the tool's port does not answer. The gateway's does. |
| **Test reachability from a second device** | A computer can reach itself even when a firewall blocks everyone else. | Use a phone on mobile data, Wi-Fi off. |
| **When in doubt, stay closed** | A stale list may still contain someone you removed. A missing, broken or expired list means nobody. | On a test server, stop `relay-enroll`. After about 3 minutes, connections end. Start it again. |
| **Test a block with a live connection** | Refusing new connections is easy. Open ones are easy to forget. | Connect a phone, run `sudo relay-block PORT`, watch it drop. |
| **Write tests that can fail** | A test that is always green proves nothing. | Remove the check you are testing. The test must turn red. |
| **Replace pairing codes after the scan** | A code on a screen can be photographed. | Scan the old code with a second phone. It must be refused. |
| **Do not count inherited group members** | Access to a parent group would silently become a shell on a computer. | Sign in with an inherited member. It must be refused. |
| **Ask again whether someone still belongs** | Sign-in shows who was allowed then, not now. | Remove a test member. Access ends after the next check, by default within about a minute. |
| **Know which path the phone uses** | Pairing over LAN can replace the remote path. It works until you leave home. | After every pairing, try mobile data. |
| **Verify the server once, then never skip the check** | A changed host key can be maintenance or someone in between. | Compare the fingerprint from `pocket-relay setup` with `sudo relay-admin client-config`. |
| **Keep secrets out of logs** | The secret address is part of the URL, so ordinary access logs would store it. | Search your logs for a test address. There should be no match. |
