# Lessons learned

What cost us time while building this. Most of it applies to any self-made tunnel. The short version as rules: [best practices](best-practices.md).

**Testing**
- **A computer reaching itself proves nothing.** It worked from the laptop and not from the phone, because a packet filter silently dropped everything from outside.
- **Pairing over LAN replaced the remote route** in the Orca app. Everything looked fine until the first walk outside.
- **An installer that logs "done" is not done.** An early version would have said so even without a certificate. Now it ends with a check of the running system.

**Shell**
- **`command | grep -q` under `pipefail` is a race.** grep stops reading at the first hit, the writer dies of SIGPIPE, the pipeline "fails", but only sometimes. `head -1` and `awk … exit` do the same. Read to the end, or put the output into a variable first.

**OpenSSH**
- **`useradd --system` creates a locked account**, and sshd without PAM refuses keys for locked accounts. The password field has to be `*` instead of `!`.
- **Since 9.8 sshd penalises addresses with failed logins.** Behind a proxy all clients share one address, so one bad client would lock out everybody. `PerSourcePenaltyExemptList` prevents it.
- **The process is called `sshd-session` now.** Scripts looking for `sshd` stop finding it.
- **sshd keeps open tunnels** when a key is no longer valid. Somebody has to end them.
- **A host key built into the client is a trap for later.** Replacing the server would have meant a new client for everybody. A host CA solves it.

**nginx**
- **`access_log off` is not enough** if the URL is a secret. The error log contains the request line too.
- **`stream {}` cannot go into `conf.d`**, that is inside `http {}`. On Ubuntu, `modules-enabled` is included at the top level.
- **Limits per address hit offices first**, not attackers. Count tunnels and phones separately.

**Access**
- **Our first block command reported success and blocked nothing**: it edited a file nobody read any more. Test a block with a live connection.
- **The next one could be walked around.** It blocked the port, and whoever held the stolen laptop just enrolled again. Block key and person.
- **The third one missed a thief who was faster.** They signed off and enrolled again first, so the operator blocked an old port, and the command said all was well. Now it finds the person behind the port, takes all their computers, looks again, and ends with an error if it cannot be sure.
- **Check when the code is used, not only when it is issued.** Minutes lie in between, enough to be removed from the group.
- **Restart from a note on disk, not from memory.** An installer that stops halfway otherwise sees new files next time and believes all is well, while the old service keeps running.
- **A list without an expiry date can be valid forever.** When the service that writes it dies, nobody is removed any more. Write the date into the list and let every reader check it.
- **Write that list on a timer of its own**, not after a round of questions to a server that may be slow.
- **"Not found" from an API may mean "you may not see it".** After moving a group, everybody would have looked like a former member.
- **Inherited group members** would have let in far more people than intended. Ask for direct members.

**Orca**
- `orca pair --mobile --address wss://…` accepts your own address, including a path. Without `wss://` in front it becomes `ws://` with Orca's port.
- **Pairing codes from the CLI do not expire.** Replace them with `--rotate` as soon as the phone is paired. Codes from the window ended after about ten minutes.
- `--rotate` replaces open codes. It does **not** lock out paired phones.
- **Orca moves to another port** if 6768 is taken. Look the port up instead of assuming it.
- A Let's Encrypt certificate was accepted by the iPhone app, version 0.0.84. There is an [open report](https://github.com/stablyai/orca/issues/84277) of a case where it was not.
- On many Linux systems `orca` is the screen reader. The CLI there is `orca-ide`.
