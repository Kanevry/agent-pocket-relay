"""Enrolment in both modes, against a fake GitLab with invented people. Takes about a minute."""
import base64
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from helper import GATEWAY, Checks, free_port, listens, service, stop, wait_for

GROUP, CLIENT = "example/relay", "app"
gitlab_port, port = free_port(), free_port()
GITLAB, ORIGIN = f"http://127.0.0.1:{gitlab_port}", f"http://127.0.0.1:{port}"
ok = Checks()
fake = dict(state="active", member=200, group=200, direct=[GROUP], sub=7, nonce=None, aud=CLIENT, iss=GITLAB, expires=None, delay=0)


class FakeGitLab(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        base = "/api/v4/groups/" + urllib.parse.quote(GROUP, safe="")
        if self.headers["PRIVATE-TOKEN"] != "token":
            return self.answer(401, {})
        time.sleep(fake["delay"])
        if self.path == base:
            return self.answer(fake["group"], {})
        m = re.fullmatch(re.escape(base) + r"/members/(\d+)", self.path)
        self.answer(fake["member"] if m else 418, {"id": int(m[1]) if m else 0, "state": fake["state"], "expires_at": fake["expires"]})

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        claims = dict(iss=fake["iss"], aud=fake["aud"], sub=str(fake["sub"]), exp=time.time() + 60, nonce=fake["nonce"],
                      groups_direct=fake["direct"], groups=["example", GROUP],  # inherited membership must never be enough
                      preferred_username="eve")
        self.answer(200, {"id_token": "x." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".x"})


threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", gitlab_port), FakeGitLab).serve_forever, daemon=True).start()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def http_call(path, data=None, **headers):
    try:
        r = opener.open(urllib.request.Request(ORIGIN + path, json.dumps(data).encode() if data is not None else None, headers))
    except urllib.error.HTTPError as e:
        r = e
    return r.status, r.read().decode(), r.headers


class Gateway:
    """A fresh data directory and the service on top of it."""

    def __init__(self, mode):
        self.mode, self.process = mode, None
        self.etc, self.data = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.mkdir(self.etc + "/blocked")
        self.write("token", "token\n")
        self.write("host_ca.pub", "ssh-ed25519 AAAAfake relay-host-ca\n")

    def write(self, name, text):
        with open(f"{self.etc}/{name}", "w") as f:
            f.write(text)

    def start(self, **settings):
        stop(self.process)
        self.process = service("enroll.py", **{**dict(
            ORIGIN=ORIGIN, AUTH_MODE=self.mode, DATA_DIR=self.data, BLOCKED_DIR=self.etc + "/blocked", ENROLL_PORT=port,
            HOST_CA_FILE=self.etc + "/host_ca.pub", GITLAB_URL=GITLAB, GITLAB_CLIENT_ID=CLIENT, GITLAB_GROUP=GROUP,
            GITLAB_TOKEN_FILE=self.etc + "/token", CHECK_S=1, WRITE_S=1, GRACE_S=4), **settings})
        assert wait_for(lambda: listens(port)), "service does not start"

    def list(self, name):
        with open(f"{self.data}/{name}.json") as f:
            return json.load(f)

    def ports(self):
        return set(self.list("routes")["routes"].values())

    def admin(self, *args):
        """relay-admin with a harmless `ss` that knows no tunnels."""
        with open(self.etc + "/ss", "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(self.etc + "/ss", 0o755)
        return subprocess.run([sys.executable, "-I", f"{GATEWAY}/relay-admin", *args], capture_output=True, text=True,
                              env={"DATA_DIR": self.data, "ETC_DIR": self.etc, "PATH": self.etc + ":" + os.environ["PATH"]})

    def lookup(self, key):
        """What sshd would be told about a key."""
        return subprocess.run([sys.executable, "-I", f"{GATEWAY}/relay-keys", *key.split()], capture_output=True, text=True,
                              env={"KEYS_FILE": self.data + "/keys.json", "BLOCKED_DIR": self.etc + "/blocked"}).stdout


def key(n):
    return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" + base64.b64encode(bytes([n]) * 38).decode().rstrip("=")[:48]


def new(n=1, name="Eve's Mac"):
    return json.loads(http_call("/a/new", {"key": key(n), "name": name})[1])


def finish(r, code, **more):
    status, body, _ = http_call("/a/finish", {"request": r["request"], "secret": r["secret"], "code": code, **more})
    return status, json.loads(body)


def browser(r, cookie=True, state=None):
    """Sign in as the fake person. Returns (status, code shown or None)."""
    _, _, headers = http_call(f"/a/k/{r['request']}/continue")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))
    if fake["nonce"] != "wrong":
        fake["nonce"] = q["nonce"]
    status, text, _ = http_call("/a/callback?" + urllib.parse.urlencode({"code": "c", "state": state or q["state"]}),
                                **({"Cookie": headers["Set-Cookie"].split(";")[0]} if cookie else {}))
    fake["nonce"] = None
    m = re.search(r"class=c>(\d{4}) (\d{4})<", text)
    return status, m and m[1] + m[2]


def enrol(n, **more):
    r = new(n)
    return finish(r, browser(r)[1], **more)


def test_gitlab(g):
    g.start()
    r = new()
    ok("gitlab: no code before the browser", finish(r, "00000000")[0] == 409)
    status, code = browser(r)
    ok("sign-in shows a code", status == 200 and code)
    ok("wrong code refused", finish(r, "00000000")[0] == 403)
    ok("wrong secret refused", finish({**r, "secret": "x"}, code)[0] == 404)
    status, first = finish(r, code)
    ok("right code enrols", status == 200 and first["port"] == 20101 and "/r/" in first["address"])
    ok("route and key are listed", g.ports() == {20101} and g.list("keys")["keys"] == {key(1): 20101})
    ok("sshd gets one restricted line", g.lookup(key(1)) == f'restrict,port-forwarding,permitlisten="127.0.0.1:20101" {key(1)}\n')
    ok("sshd gets nothing for an unknown key", g.lookup(key(9)) == "")
    stored = b"".join(open(f"{g.data}/{f}", "rb").read() for f in os.listdir(g.data))
    ok("address is stored as a hash only", first["address"].split("/r/")[1].encode() not in stored)
    ok("a code works once", finish(r, code)[0] == 404)
    ok("link in another browser is worthless", browser(new(2), cookie=False)[0] == 400)
    ok("wrong state", browser(new(2), state="x" * 43)[0] == 400)
    for what, name, value, expected in [
            ("not in the group", "direct", ["example"], 403), ("no groups at all", "direct", None, 403),
            ("blocked account", "state", "blocked", 403), ("member list says no", "member", 404, 403),
            ("membership has ended", "expires", "2020-01-01", 403), ("GitLab fails during sign-in", "member", 500, 403),
            ("other application", "aud", "other", 502), ("other issuer", "iss", "http://evil.example", 502), ("wrong nonce", "nonce", "wrong", 502)]:
        before, fake[name] = fake[name], value
        r = new(2)
        status, code = browser(r)
        fake[name] = before
        ok(f"refused: {what}", status == expected and not code and finish(r, "1")[0] in (403, 409))
    fake["sub"] = 8
    status, _ = enrol(1)
    fake["sub"] = 7
    ok("a key cannot move to another person", status == 403)
    status, r = enrol(1)
    ok("renewal keeps address and port", status == 200 and r["address"] is None and r["port"] == first["port"])
    status, second = enrol(1, new_address=True)
    ok("new address on request", second["address"] and second["address"] != first["address"] and len(g.ports()) == 1)
    r = new(2)
    browser(r)
    ok("five wrong codes, then it is over", [finish(r, "1")[0] for _ in range(6)] == [403] * 5 + [429])
    ok("computer name is harmless in the page", "<script" not in http_call("/a/k/" + new(3, "<script>x")["request"])[1])
    ok("broken requests: 400", [http_call("/a/new", d)[0] for d in ({}, {"key": "ssh-rsa A", "name": "x"}, [])] == [400] * 3)
    ok("client configuration", http_call("/a/client-config")[1] == "GATEWAY=127.0.0.1\nHOST_CA=ssh-ed25519 AAAAfake\nPROFILE=orca\n")

    _, r = enrol(5)
    ok("block: works", r["port"] in g.ports() and g.admin("block", str(r["port"])).returncode == 0 and g.lookup(key(5)) == "")
    ok("block: gone from the list and stays away", wait_for(lambda: r["port"] not in g.ports(), 3) and not time.sleep(2.2) and r["port"] not in g.ports())
    ok("block: signing in again does not lift it", enrol(5)[0] == 403)
    ok("unblock: back again", g.admin("unblock", str(r["port"])).returncode == 0 and wait_for(lambda: r["port"] in g.ports(), 3))
    for what, damage in (("broken", lambda f: open(f, "w").write("{broken")), ("missing", os.remove)):
        for name in ("routes", "keys"):
            damage(f"{g.data}/{name}.json")
        ok(f"lists {what}: sshd gets nothing", g.lookup(key(5)) == "")
        ok(f"lists {what}: block still works", g.admin("block", str(r["port"])).returncode == 0)
        ok(f"lists {what}: written again, blocked one missing", wait_for(lambda: os.path.exists(g.data + "/routes.json") and "broken" not in open(g.data + "/routes.json").read(), 3) and g.ports() == {20101})
        g.admin("unblock", str(r["port"]))
        wait_for(lambda: r["port"] in g.ports(), 3)
    ok("leave: wrong address removes nothing", json.loads(http_call("/a/leave", {"address": "wss://x/r/y", "key": key(5)})[1])["removed"] == 0)
    ok("leave: the computer can give up its place", json.loads(http_call("/a/leave", {"address": r["address"], "key": key(5)})[1])["removed"] == 1 and r["port"] not in g.ports())

    fake["member"] = 500
    time.sleep(2)
    ok("short GitLab outage: stays connected", g.ports() == {20101})
    ok("long outage: nothing is valid", wait_for(lambda: not g.ports(), 5))
    fake["member"] = 200
    ok("GitLab is back: valid again", wait_for(lambda: g.ports() == {20101}, 3))
    fake.update(member=404, group=404)
    time.sleep(2)
    ok("group unreadable is an outage, not a removal", g.ports() == {20101})
    fake.update(member=500, group=200)
    g.start()
    ok("restart without GitLab: nothing is valid", not g.ports())
    fake["member"] = 200
    ok("restart with GitLab: valid again", wait_for(lambda: g.ports() == {20101}, 3))
    start, fake["state"] = time.time(), "blocked"
    ok("account blocked: access gone", wait_for(lambda: not g.ports(), 4))
    print(f"      after {time.time() - start:.1f} s, checking every 1 s")
    fake["state"] = "active"
    time.sleep(2.2)
    ok("stays out until the person signs in again", not g.ports() and enrol(1)[0] == 200 and g.ports() == {20101})

    fake["delay"] = 5
    g.start(LIST_VALID_S=2)
    ok("GitLab is slow: lists are written on time", not time.sleep(3) and g.list("routes")["valid_until"] > time.time())
    fake["delay"] = 0

    g.start(LIST_VALID_S=2, WRITE_S=60, CHECK_S=60)
    enrol(1)
    ok("service hangs: list is valid at first", g.lookup(key(1)) != "")
    time.sleep(3)
    ok("service hangs: list runs out by itself", g.lookup(key(1)) == "")

    g.start(VALID_S=3)
    _, r = enrol(4)
    ok("fixed end: valid at first", r["port"] in g.ports())
    ok("fixed end: over afterwards", wait_for(lambda: r["port"] not in g.ports(), 6))
    g.start(VALID_S=1, RETENTION_S=0)
    _, r = enrol(6)
    wait_for(lambda: f"{r['port']} " not in g.admin("list").stdout, 5)
    ok("old enrolments are deleted", f"{r['port']} " not in g.admin("list").stdout)


def test_code(g):
    g.start(MACHINES_PER_PERSON=2)
    r = new()
    ok("code: no link, no browser", r["mode"] == "code" and r["link"] is None and http_call("/a/callback")[0] == 404)
    ok("code: guessing fails", finish(r, "A" * 16)[0] == 403)
    invite = lambda *a: re.search(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", g.admin("invite", *a).stdout)[0]
    code = invite()
    ok("code: stored as a hash only", not any(code.replace("-", "").encode() in open(f"{g.data}/{f}", "rb").read() for f in os.listdir(g.data)))
    status, first = finish(r, code.lower().replace("-", " "))
    ok("code: enrols, whatever the spelling", status == 200 and g.ports() == {first["port"]})
    ok("code: works once", finish(new(2), code)[0] == 403)
    ok("code: renewal keeps the address", finish(new(1), invite())[1]["address"] is None)
    ok("code: a key cannot move to another person", finish(new(1), invite("bob"))[0] == 403)
    ok("code: limit per person", finish(new(2), invite())[0] == 200 and finish(new(3), invite())[0] == 403 and finish(new(3), invite("bob"))[0] == 200)
    listing = g.admin("list").stdout
    ok("list shows people and state", "bob" in listing and "owner" in listing and "offline" in listing)
    ok("strange names refused", g.admin("invite", "a;b").returncode != 0 and g.admin("block", "443").returncode != 0)
    g.start()
    ok("code: valid again right after a restart", wait_for(lambda: len(g.ports()) == 3, 3))


gateways = Gateway("gitlab"), Gateway("code")
try:
    test_gitlab(gateways[0])
    stop(gateways[0].process)
    test_code(gateways[1])
finally:
    stop(*(g.process for g in gateways))
ok.finish()
