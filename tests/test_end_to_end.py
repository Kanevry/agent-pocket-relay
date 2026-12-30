"""The whole chain on loopback: the real nginx, sshd and ssh with the files install.sh renders, the Linux client, and a
fake Orca. Only ports, paths and user names are changed, because this runs without root.

Phone (TLS) -> nginx -> broker -> tunnel (SSH through the same port) -> fake Orca
"""
import getpass
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

from helper import HELLO, ROOT, Checks, FakeOrca, Peer, free_port, free_tunnel_port, listens, sealed, service, stop, wait_for

SSHD, NGINX = "/usr/sbin/sshd", shutil.which("nginx") or "/usr/sbin/nginx"
if not (os.path.exists(SSHD) and os.path.exists(NGINX)):
    print("SKIPPED: this test needs nginx and sshd")
    sys.exit(0 if not os.environ.get("CI") else 1)

ok, tmp, user = Checks(), os.path.realpath(tempfile.mkdtemp()), getpass.getuser()
DOMAIN, stage, home = "relay.example.org", tmp + "/stage", tmp + "/home"
ports = {n: free_port() for n in (443, 80, 8443, 2222, 2223, 7000, 7100)}
running = []


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def read(path):
    with open(path) as f:
        return f.read()


def run(*command, **k):
    return subprocess.run(command, capture_output=True, text=True, **k)


# ---- Render the real files, then move them away from system paths and ports
write(tmp + "/config.env", f"DOMAIN={DOMAIN}\nTLS_CERT={tmp}/cert.pem\nTLS_KEY={tmp}/key.pem\n")
rendered = run("/bin/bash", ROOT + "/server/install.sh", "--render", stage, "--config", tmp + "/config.env")
ok("install.sh renders all files", rendered.returncode == 0)


def adapt(path):
    text = read(stage + path)
    for old, new in ports.items():
        text = re.sub(rf"(127\.0\.0\.1:|\[::\]:|listen ){old}\b", rf"\g<1>{new}", text)
    text = re.sub(r"\n\s*listen \[::\]:.*", "", text).replace("listen ", "listen 127.0.0.1:") if "/nginx/" in path else text
    text = text.replace("127.0.0.1:127.0.0.1:", "127.0.0.1:")
    text = text.replace("/etc/relay", stage + "/etc/relay").replace("/var/lib/relay", stage + "/var/lib/relay")
    write(stage + path, text, 0o755 if "/relay-" in path and "." not in os.path.basename(path) else 0o644)
    return stage + path


nginx_files = [adapt(p) for p in ("/etc/nginx/modules-enabled/90-relay-stream.conf", "/etc/nginx/conf.d/relay-acme.conf", "/etc/nginx/conf.d/relay-https.conf")]
keys_command, data = adapt("/opt/relay/relay-keys"), stage + "/var/lib/relay"
etc = stage + "/etc/relay"
for d in (data, etc + "/ssh", etc + "/blocked", home, tmp + "/bin"):
    os.makedirs(d, exist_ok=True)
run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", f"/CN={DOMAIN}",
    "-addext", f"subjectAltName=DNS:{DOMAIN}", "-keyout", tmp + "/key.pem", "-out", tmp + "/cert.pem")
module = "/usr/lib/nginx/modules/ngx_stream_module.so"
write(tmp + "/nginx.conf", (f"load_module {module};\n" if os.path.exists(module) else "")
      + f"pid {tmp}/nginx.pid;\ndaemon off;\nworker_processes 1;\nerror_log {tmp}/nginx.log;\ninclude {nginx_files[0]};\nevents {{}}\nhttp {{\n"
      + "".join(f"  {k}_temp_path {tmp}/{k};\n" for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
      + "".join(f"  include {f};\n" for f in nginx_files[1:]) + "}\n")
nginx = [NGINX, "-p", tmp, "-e", tmp + "/nginx.log", "-c", tmp + "/nginx.conf"]
result = run(*nginx, "-t")
ok("nginx accepts the rendered configuration", result.returncode == 0 or print(result.stderr))

# sshd insists that its helper belongs to root. Here python does, and gets the helper as an argument.
python = next(p for p in ("/usr/bin/python3", "/usr/local/bin/python3") if os.path.exists(p) and os.stat(p).st_uid == 0)
config = adapt("/etc/relay/sshd_config")
write(config, read(config).replace("AllowUsers relay-tunnel", f"AllowUsers {user}").replace("CommandUser nobody", f"CommandUser {user}")
      .replace("AuthorizedKeysCommand /opt/relay/relay-keys", f'AuthorizedKeysCommand {python} -I "{keys_command}"'))

# `ss` and `systemctl` do not exist everywhere. These stand-ins only know what the test needs.
write(tmp + "/bin/ss", f"""#!/bin/sh
echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'  # a real server always has one
exec {sys.executable} -c 'import os, re, subprocess
out = subprocess.run(["lsof", "-nP", "-iTCP@127.0.0.1:" + open("{tmp}/ports").read(), "-sTCP:LISTEN", "-Fpn"], capture_output=True, text=True).stdout
for line in out.splitlines():
    if line[0] == "p":
        pid = line[1:]
        # what systemd would have written for a process of relay-sshd.service
        d = "{tmp}/proc/" + pid; os.makedirs(d, exist_ok=True); own = pid != open("{tmp}/foreign").read()
        open(d + "/cgroup", "w").write("0::/system.slice/%s.service" % ("relay-sshd" if own else "ssh"))
    elif line[0] == "n": print("LISTEN 0 128", line[1:], "0.0.0.0:*", "users:((x,pid=%s,fd=1))" % pid)'
""", 0o755)
write(tmp + "/foreign", "")
write(tmp + "/ports", "29999")  # only ports of this run: the enforcer must not touch anybody else's processes here
write(tmp + "/bin/systemctl", "#!/bin/sh\nexit 0\n", 0o755)
write(tmp + "/bin/journalctl", "#!/bin/sh\necho last message\n", 0o755)
write(tmp + "/bin/orca-ide", f"""#!/bin/sh
echo "$5" >> "{tmp}/pairings"
echo '{{"url":"orca://pair?code=invented"}}'
""", 0o755)
write(tmp + "/bin/qrencode", f"#!/bin/sh\ncat > '{tmp}/qr'\n", 0o755)
PATH = tmp + "/bin:" + os.environ["PATH"]


def admin(*args):
    return run(sys.executable, "-I", ROOT + "/server/gateway/relay-admin", *args, env={"DATA_DIR": data, "ETC_DIR": etc, "PROC_DIR": tmp + "/proc", "PATH": PATH})


def client(*args, answers="", script=ROOT + "/client/linux/pocket-relay"):
    """The Linux client. The only change: the name of the gateway leads to this computer."""
    trick = ("import runpy, socket, sys; real = socket.getaddrinfo; socket.getaddrinfo = lambda h, *a, **k: real('127.0.0.1', *a, **k); "
             "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')")
    return run(sys.executable, "-c", trick, script, *args, input=answers,
               env={"HOME": home, "PATH": PATH, "SSL_CERT_FILE": tmp + "/cert.pem", "POCKET_RELAY_PORT": str(ports[443])})


def ssh_command(remote=None):
    """The command from the systemd unit, with this test's port, user and address."""
    unit = read(home + "/.config/systemd/user/pocket-relay.service")
    values = dict(line.split("=", 1) for line in read(home + "/.config/pocket-relay/tunnel.env").splitlines())
    values["GATEWAY_PORT"] = str(ports[443])
    if remote:
        values["REMOTE_PORT"] = str(remote)
    line = re.search(r"ExecStart=(.*)", unit)[1].replace("%h", home)
    command = [re.sub(r"\$\{(\w+)\}", lambda m: values[m[1]], w) for w in line.split()]
    assert command[-1] == f"relay-tunnel@{DOMAIN}"
    return command[:-1] + [f"{user}@127.0.0.1"]


def tunnel(**k):
    running.append(subprocess.Popen(ssh_command(**k), stderr=subprocess.PIPE, text=True))
    return running[-1]


def start_sshd():
    running.append(subprocess.Popen([SSHD, "-D", "-e", "-f", config], stderr=open(tmp + "/sshd.log", "a")))
    assert wait_for(lambda: listens(ports[2222])), read(tmp + "/sshd.log")
    return running[-1]


tls = ssl.create_default_context(cafile=tmp + "/cert.pem")


def phone(address):
    p = Peer.connect(ports[443], urllib.parse.urlsplit(address).path, lambda s: tls.wrap_socket(s, server_hostname=DOMAIN), DOMAIN)
    if p.status == "101":
        p.send(1, json.dumps(HELLO))
        p.ready = p.receive()
    return p


try:
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-ca", "-f", etc + "/ssh/host_ca")
    result = admin("rotate-host-key", "--no-restart")
    ok("host key is created and signed by the CA", result.returncode == 0 or print(result.stderr))
    running += [service("enroll.py", ORIGIN=f"https://{DOMAIN}", AUTH_MODE="code", DATA_DIR=data, BLOCKED_DIR=etc + "/blocked",
                        HOST_CA_FILE=etc + "/ssh/host_ca.pub", ENROLL_PORT=ports[7100], WRITE_S=1),
                service("broker.py", BROKER_PORT=ports[7000], ROUTES_FILE=data + "/routes.json", BLOCKED_DIR=etc + "/blocked"),
                subprocess.Popen(nginx)]
    sshd = start_sshd()
    assert wait_for(lambda: all(listens(ports[p]) for p in (443, 7000, 7100)))
    orca = FakeOrca()
    with sqlite3.connect(data + "/relay.db") as db:  # the next computer gets a port that is free here
        db.execute("INSERT INTO sqlite_sequence VALUES('machines', ?)", (free_tunnel_port() - 20101,))

    # ---- Enrol with the Linux client
    result = client("setup", DOMAIN)
    fingerprint = run("ssh-keygen", "-lf", etc + "/ssh/host_ca.pub").stdout.split()[1]
    ok("client: setup over TLS shows the CA fingerprint", fingerprint in result.stdout or print(result.stderr))
    code = re.search(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", admin("invite").stdout)[0]
    result = client("on", f"--local-port={orca.port}", answers=f"WRONG\n{code}\n")
    ok("client: enrols with a one-time code, after one wrong one", "Not accepted: wrong or expired code" in result.stdout and "Tunnel started" in result.stdout or print(result))
    ok("client: says that it has no filter of its own", "no message filter" in result.stdout)
    address, port = read(home + "/.config/pocket-relay/address").strip(), int(read(home + "/.config/pocket-relay/port"))
    write(tmp + "/ports", str(port))
    ok("client: files are private", all(os.stat(f"{home}/.config/pocket-relay/{f}").st_mode & 0o77 == 0 for f in ("address", "id_ed25519", "port")))
    ok("phone before the tunnel is up: 503", phone(address).status == "503")

    result = client("pair", answers="\n")
    ok("client: pairing code shown, then replaced", result.returncode == 0 and read(tmp + "/qr") == "orca://pair?code=invented"
       and read(tmp + "/pairings").split() == [address, "127.0.0.1"] and address not in result.stdout)
    client("pair")
    ok("client: also replaced if interrupted", read(tmp + "/pairings").split()[-1] == "127.0.0.1")
    ok("client: status with the gateway up", "(reachable)" in client("status").stdout)

    good_address = read(home + "/.config/pocket-relay/address")
    write(home + "/.config/pocket-relay/address", good_address.replace(DOMAIN, "evil.example.org"), 0o600)
    ok("client: a strange address does not reach Orca", client("pair", answers="\n").returncode != 0 and "evil" not in read(tmp + "/pairings"))
    write(home + "/.config/pocket-relay/address", good_address, 0o600)

    # ---- The normal case
    good = tunnel()
    ok("tunnel comes up through the TLS port", wait_for(lambda: listens(port)) or print(good.stderr.read() if good.poll() else "", read(tmp + "/sshd.log")))
    p = phone(address)
    ok("phone reaches Orca", p.status == "101" and json.loads(p.ready[1])["type"] == "e2ee_ready")
    big = sealed(2, 300_000)
    p.send(2, big)
    ok("data arrives unchanged in both directions", p.receive() == (2, big))
    # All requests, not just the last one: this test's own look at the port also counts as a connection, without a request.
    seen, secret = [r for r in orca.requests if r != ["- 000 closed"]], urllib.parse.urlsplit(address).path[3:]
    ok("Orca does not learn the secret path", [r[0] for r in seen] == ["GET / HTTP/1.1"] and len(secret) == 43 and secret not in str(orca.requests))
    ok("wrong path: 404", phone("wss://x/r/" + "x" * 43).status == "404" and phone("wss://x/").status == "404")
    ok("secret path without WebSocket: 404", b" 404 " in run("curl", "-sS", "-i", "--cacert", tmp + "/cert.pem", "--connect-to", f"::127.0.0.1:{ports[443]}", "https://" + address[6:]).stdout.encode())
    ok("no secret path in nginx logs", address.split("/r/")[1] not in read(tmp + "/nginx.log"))

    # ---- What an enrolled computer must not be able to do
    ok("another computer's port is refused", tunnel(remote=port + 1).wait(20) != 0 and not listens(port + 1))
    no_tunnel = [a for a in ssh_command() if a != "-R" and not a.startswith("127.0.0.1:")]
    ok("a shell or command is refused", run(*[a for a in no_tunnel if a != "-N"], "id", timeout=20).returncode != 0)
    local = free_port()
    forward = subprocess.Popen(no_tunnel[:-1] + ["-L", f"127.0.0.1:{local}:127.0.0.1:{ports[7000]}", no_tunnel[-1]], stderr=subprocess.PIPE, text=True)
    running.append(forward)
    signed_in = wait_for(lambda: listens(local))
    try:
        with socket.create_connection(("127.0.0.1", local), 3) as s:
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
            reached = s.recv(100)
    except OSError:
        reached = b""
    stop(forward)
    ok("reaching other services on the gateway is refused", signed_in and reached == b"" and "administratively prohibited" in forward.stderr.read())
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", tmp + "/stranger")
    stranger = [tmp + "/stranger" if a.endswith("/id_ed25519") else a for a in ssh_command()]
    ok("an unknown key is refused", "Permission denied" in run(*stranger, timeout=20).stderr)

    # ---- Host keys
    stop(good)
    ok("phone is cut when the tunnel ends", p.receive() is None)
    before = read(etc + "/ssh/host_key.pub")
    ok("host key is replaced", admin("rotate-host-key", "--no-restart").returncode == 0 and read(etc + "/ssh/host_key.pub") != before)
    stop(sshd)
    sshd = start_sshd()
    good = tunnel()
    ok("new host key, same CA: the computer connects without any change", wait_for(lambda: listens(port)))
    stop(good, sshd)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", tmp + "/other_ca")
    ok("relay-admin refuses a CA the computers do not know", admin("rotate-host-key", tmp + "/other_ca", "--no-restart").returncode != 0)
    known = read(etc + "/ssh/host_ca.pub")
    shutil.copy(tmp + "/other_ca.pub", etc + "/ssh/host_ca.pub")
    admin("rotate-host-key", tmp + "/other_ca", "--no-restart")
    sshd = start_sshd()
    ok("gateway with a different CA: the computer refuses", "Host key verification failed" in run(*ssh_command(), timeout=20).stderr and not listens(port))
    write(etc + "/ssh/host_ca.pub", known)
    admin("rotate-host-key", "--no-restart")
    stop(sshd)
    sshd = start_sshd()

    # ---- Blocking and the enforcer
    good, p = tunnel(), None
    wait_for(lambda: listens(port))
    session = re.search(r"pid=(\d+)", run(tmp + "/bin/ss").stdout)[1]
    write(tmp + "/foreign", session)
    ok("an SSH session that is not from relay-sshd is left alone", admin("block", str(port)).returncode != 0 and listens(port))
    write(tmp + "/foreign", "")
    admin("unblock", str(port))
    wait_for(lambda: f'": {port}' in read(data + "/keys.json") and f": {port}" in read(data + "/routes.json"), 5)
    p, start = phone(address), time.time()
    result = admin("block", str(port))
    ok("block ends the tunnel", result.returncode == 0 and not listens(port) or print(result))
    ok("block cuts the phone", p.receive() is None)
    print(f"      after {time.time() - start:.1f} s")
    ok("blocked computer cannot return", tunnel().wait(20) != 0 and phone(address).status == "404")
    admin("unblock", str(port))
    wait_for(lambda: f'": {port}' in read(data + "/keys.json"), 5)
    enforcer = subprocess.Popen([sys.executable, "-I", ROOT + "/server/gateway/relay-admin", "enforce"], stdout=subprocess.DEVNULL,
                                env={"DATA_DIR": data, "ETC_DIR": etc, "PROC_DIR": tmp + "/proc", "PATH": PATH})
    running.append(enforcer)
    good = tunnel()
    ok("after unblocking the tunnel is back and the enforcer leaves it alone", wait_for(lambda: listens(port)) and not time.sleep(4) and listens(port))
    shutil.copytree(home, tmp + "/copy")
    result = client("remove")
    ok("client: remove signs off and leaves nothing", result.returncode == 0 and "does not answer" not in result.stdout and os.listdir(home + "/.config/pocket-relay") in ([], ["local-port"])
       and wait_for(lambda: f'": {port}' not in read(data + "/keys.json"), 3))
    ok("signed off: the enforcer ends the tunnel", wait_for(lambda: not listens(port), 8))
    home = tmp + "/copy"
    code = re.search(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", admin("invite").stdout)[0]
    client("on", "--renew", f"--local-port={orca.port}", answers=code + "\n")
    port = int(read(home + "/.config/pocket-relay/port"))
    write(tmp + "/ports", str(port))
    good = tunnel()
    ok("enrolled again, connected again", wait_for(lambda: listens(port)))

    # ---- The stolen laptop: signed off and enrolled again with a new key, then the operator blocks the port they know
    known = port
    client("remove")
    client("setup", DOMAIN)
    code = re.search(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", admin("invite").stdout)[0]
    client("on", f"--local-port={orca.port}", answers=code + "\n")
    port, address = int(read(home + "/.config/pocket-relay/port")), read(home + "/.config/pocket-relay/address").strip()
    write(tmp + "/ports", str(port))
    good = tunnel()
    wait_for(lambda: listens(port))
    p, start = phone(address), time.time()
    ok("theft: connected on another port", port != known and p.status == "101")
    result = admin("block", str(known))
    ok("theft: blocking the old port ends the new tunnel", result.returncode == 0 and not listens(port) or print(result))
    ok("theft: the phone is cut", p.receive() is None)
    print(f"      after {time.time() - start:.1f} s, including two seconds of checking")
    ok("theft: the computer cannot return", tunnel().wait(20) != 0)
    admin("unblock", str(known))
    admin("unblock", str(port))
    wait_for(lambda: f'": {port}' in read(data + "/keys.json"), 5)
    good = tunnel()
    ok("theft: found again and unblocked, it is back", wait_for(lambda: listens(port)))
    stop(running[0])
    write(data + "/routes.json", "{broken")
    ok("enrolment dead, list broken: the enforcer ends the tunnel", wait_for(lambda: not listens(port), 8))
    result = client("status")
    ok("client: status with the gateway down still shows the tunnel", "not reachable" in result.stdout and "Tunnel:" in result.stdout and "last message" in result.stdout)
    result = client("remove")
    ok("client: remove works without the gateway", result.returncode == 0 and "does not answer" in result.stdout and not os.path.exists(home + "/.config/pocket-relay/id_ed25519"))
finally:
    stop(*reversed(running))
ok.finish(44)
