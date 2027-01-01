"""A fake GitLab with invented people, and the enrolment service on a fresh data directory. Shared by the tests."""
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

from helper import GATEWAY, free_port, listens, service, stop, wait_for

GROUP, CLIENT = "example/relay", "app"
gitlab_port, port = free_port(), free_port()
GITLAB, ORIGIN = f"http://127.0.0.1:{gitlab_port}", f"http://127.0.0.1:{port}"
fake = dict(state="active", member=200, group=200, direct=[GROUP], sub=7, nonce=None, aud=CLIENT, iss=GITLAB, expires=None, delay=0, refuse=(), cut=(), user={}, profile=200, why="insufficient_scope")
revoked = []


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
        if self.path == "/api/v4/user" and self.headers["Authorization"] == "Bearer personal":
            return self.answer(fake["profile"], {"id": fake["sub"], "state": "active", **fake["user"]} if fake["profile"] == 200 else {"error": fake["why"]})
        if self.headers["PRIVATE-TOKEN"] != "token":
            return self.answer(401, {})
        time.sleep(fake["delay"])
        if self.path == base:
            return self.answer(fake["group"], {})
        m = re.fullmatch(re.escape(base) + r"/members/(\d+)", self.path)
        if m and int(m[1]) in fake["cut"]:  # announces more than it sends
            self.send_response(200)
            self.send_header("Content-Length", "999")
            self.end_headers()
            self.wfile.write(b"{")
            return None
        if m and int(m[1]) in fake["refuse"]:
            return self.answer(404, {})
        self.answer(fake["member"] if m else 418, {"id": int(m[1]) if m else 0, "state": fake["state"], "expires_at": fake["expires"]})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path == "/oauth/revoke":
            revoked.append(dict(urllib.parse.parse_qsl(body))["token"])
            return self.answer(200, {})
        claims = dict(iss=fake["iss"], aud=fake["aud"], sub=str(fake["sub"]), exp=time.time() + 60, nonce=fake["nonce"],
                      groups_direct=fake["direct"], groups=["example", GROUP],  # inherited membership must never be enough
                      preferred_username="eve")
        self.answer(200, {"access_token": "personal", "id_token": "x." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".x"})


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
            GITLAB_TOKEN_FILE=self.etc + "/token", CHECK_S=1, WRITE_S=1, GRACE_S=4, REQUIRE_2FA="no", DENY_EXTERNAL="no"), **settings})
        assert wait_for(lambda: listens(port)), "service does not start"

    def list(self, name):
        with open(f"{self.data}/{name}.json") as f:
            return json.load(f)

    def ports(self):
        return set(self.list("routes")["routes"].values())

    def admin(self, *args, ss="", script=f"{GATEWAY}/relay-admin", limit=None):
        """relay-admin with a harmless `ss` that knows no tunnels, or does what the test wants."""
        with open(self.etc + "/ss", "w") as f:
            f.write(f"#!/bin/sh\n{ss or 'echo LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'}\n")
        os.chmod(self.etc + "/ss", 0o755)
        try:
            return subprocess.run([sys.executable, "-I", script, *args], capture_output=True, text=True, timeout=limit,
                                  env={"DATA_DIR": self.data, "ETC_DIR": self.etc, "PATH": self.etc + ":" + os.environ["PATH"]})
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(args, -1, "", "did not end")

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


def browser(r, cookie=True, state=None, error=None, **more):
    """Sign in as the fake person: page with the warning, GitLab, page with the code. Returns (status, code or None)."""
    _, _, headers = http_call(f"/a/k/{r['request']}")
    _, _, headers = http_call(f"/a/k/{r['request']}/continue", Cookie=(headers["Set-Cookie"] or "").split(";")[0])
    browser.scope = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["scope"][0]
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))
    if fake["nonce"] != "wrong":
        fake["nonce"] = q["nonce"]
    status, text, browser.headers = http_call("/a/callback?" + urllib.parse.urlencode({**({"error": error} if error else {"code": "c"}), "state": state or q["state"]}),
                                **({"Cookie": headers["Set-Cookie"].split(";")[0]} if cookie else {}), **more)
    fake["nonce"] = None
    m = re.search(r"<p class=code [^>]*><span>(\d{4})</span> <span>(\d{4})</span>", text)
    browser.page = text
    return status, m and m[1] + m[2]


def enrol(n, **more):
    r = new(n)
    return finish(r, browser(r)[1], **more)
