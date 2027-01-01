#!/usr/bin/env python3
"""Enrolment: ties a computer's SSH key to a person and decides which computers are valid right now.

A computer registers its key (/a/new). The person then proves who they are and gets a code, which has to be typed at that
computer (/a/finish). A link sent to somebody else is therefore worthless.

AUTH_MODE=gitlab  The browser signs in to GitLab; the code appears there. Direct, active membership of one group is
                  required, checked at sign-in and again every CHECK_S seconds.
AUTH_MODE=code    No identity provider. The operator creates a one-time code with `relay-admin invite`.

People are stored together with where they come from. After a change of AUTH_MODE or GITLAB_URL, everybody has to enrol
again and gets a new port and address. A port blocked by the operator also blocks its key and its person from enrolling.

Writes routes.json (broker) and keys.json (sshd). Both carry an expiry of their own, so access ends even if this service
hangs. Secret paths are stored as hashes, personal tokens not at all. Standard library only.
"""
import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves it out. Only root can write there
import pages  # noqa: E402

ORIGIN = os.environ["ORIGIN"]
MODE = os.environ["AUTH_MODE"]
PROFILE = os.environ.get("PROFILE", "orca")
DATA = os.environ.get("DATA_DIR", "/var/lib/relay")
BLOCKED = os.environ.get("BLOCKED_DIR", "/etc/relay/blocked")
BRANDING = os.environ.get("BRANDING_DIR", "/etc/relay/branding")
CA_FILE = os.environ.get("HOST_CA_FILE", "/etc/relay/ssh/host_ca.pub")
CHECK_S = int(os.environ.get("CHECK_S", 60))
GRACE_S = int(os.environ.get("GRACE_S", 1800))
VALID_S = int(os.environ.get("VALID_S", 30 * 86400))
RETENTION_S = int(os.environ.get("RETENTION_S", 30 * 86400))
REQUIRE_2FA = os.environ.get("REQUIRE_2FA", "yes") != "no"  # only an explicit "no" switches it off
DENY_EXTERNAL = os.environ.get("DENY_EXTERNAL", "yes") != "no"
PER_PERSON = int(os.environ.get("MACHINES_PER_PERSON", 5))
WRITE_S = int(os.environ.get("WRITE_S", 15))
LIST_VALID_S = int(os.environ.get("LIST_VALID_S", 180))
REQUEST_S, REQUESTS_MAX, TRIES, FIRST_PORT, LAST_PORT = 600, 200, 5, 20101, 29999

lock, requests = threading.RLock(), {}
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()

db = sqlite3.connect(DATA + "/relay.db", check_same_thread=False, timeout=5)
db.row_factory = sqlite3.Row
db.executescript("""PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS machines(id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL, person TEXT NOT NULL,
  name TEXT NOT NULL, key TEXT UNIQUE NOT NULL, route TEXT NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL,
  blocked TEXT);
CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, person TEXT NOT NULL, until INTEGER NOT NULL);""")


def port_of(machine_id):
    return FIRST_PORT - 1 + machine_id  # AUTOINCREMENT never hands out an old number again


def log(message):
    print(message, flush=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


SCOPES = "the GitLab application needs the scopes openid and read_user, see docs/configuration.md"
NO_ANSWER = (OSError, ValueError, AttributeError, http.client.HTTPException)
http_client = urllib.request.build_opener(NoRedirect)


def lacks_scope(error):
    """Does GitLab itself say so (RFC 6750)? Other refusals have other reasons, for example an address it has locked out."""
    try:
        return "insufficient_scope" in (error.headers.get("WWW-Authenticate") or "") + error.read(2000).decode("utf-8", "replace")
    except NO_ANSWER:
        return False


class GitLab:
    """Sign-in through OpenID Connect with PKCE, membership through the group members API."""

    def __init__(self):
        self.url = os.environ["GITLAB_URL"].rstrip("/")
        self.client = os.environ["GITLAB_CLIENT_ID"]
        self.group = os.environ["GITLAB_GROUP"]
        with open(os.environ["GITLAB_TOKEN_FILE"], encoding="utf-8") as f:
            self.token = f.read().strip()

    def owns(self, subject):
        return re.fullmatch(re.escape(f"gitlab:{self.url}:") + "[0-9]+", subject) is not None  # not just the beginning: a port may follow

    def get(self, path):
        request = urllib.request.Request(f"{self.url}/api/v4/groups/{urllib.parse.quote(self.group, safe='')}{path}",
                                         headers={"PRIVATE-TOKEN": self.token})
        with http_client.open(request, timeout=10) as r:
            return json.load(r)

    def check(self, subject):
        """True, False (certainly not a member) or None (no usable answer)."""
        if not self.owns(subject):
            return False
        number = subject.rsplit(":", 1)[1]
        try:
            m = self.get(f"/members/{int(number)}")
            return (str(m.get("id")) == number and m.get("state") == "active"
                    and (m.get("expires_at") or "9999") > time.strftime("%Y-%m-%d"))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                return None
        except NO_ANSWER:
            return None
        try:  # 404 also happens when the group moved or the token lost access. Only a readable group makes it a "no".
            self.get("")
            return False
        except NO_ANSWER:
            return None

    def login_url(self, r):
        challenge = base64.urlsafe_b64encode(hashlib.sha256(r["verifier"].encode()).digest()).decode().rstrip("=")
        return self.url + "/oauth/authorize?" + urllib.parse.urlencode({
            "client_id": self.client, "redirect_uri": ORIGIN + "/a/callback", "response_type": "code",
            "scope": "openid read_user" if REQUIRE_2FA or DENY_EXTERNAL else "openid", "state": r["state"], "nonce": r["nonce"], "code_challenge_method": "S256",
            "code_challenge": challenge})

    def person(self, code, r):
        """Exchange the code. Returns (subject, name, reason to refuse or None). Reasons are keys of pages.TEXTS."""
        body = urllib.parse.urlencode({"grant_type": "authorization_code", "client_id": self.client, "code": code,
                                       "redirect_uri": ORIGIN + "/a/callback", "code_verifier": r["verifier"]}).encode()
        with http_client.open(urllib.request.Request(self.url + "/oauth/token", body), timeout=15) as answer:
            tokens = json.load(answer)
        token = tokens["id_token"]
        # Fetched straight from GitLab over TLS, so these checks suffice (OpenID Connect Core, "ID Token Validation", item 6).
        part = token.split(".")[1]
        c = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        if (c["iss"].rstrip("/") != self.url or c["aud"] != self.client or c["exp"] < time.time()
                or not hmac.compare_digest(str(c.get("nonce")), r["nonce"])):
            raise ValueError("claims")
        number = int(c["sub"])
        subject, refusal = f"gitlab:{self.url}:{number}", None
        if REQUIRE_2FA or DENY_EXTERNAL:
            refusal = self.account_problem(tokens["access_token"], number)
        if refusal is None:  # a problem of the account itself is named first
            member = self.group in (c.get("groups_direct") or []) and self.check(subject)
            if member is not True:
                refusal = "no_answer" if member is None else "not_member"
        return subject, str(c.get("preferred_username") or number), refusal

    def account_problem(self, token, number):
        """Look at the account itself, once, with the person's own token. Whatever is missing counts as a refusal."""
        try:
            request = urllib.request.Request(self.url + "/api/v4/user", headers={"Authorization": "Bearer " + token})
            with http_client.open(request, timeout=10) as r:
                user = json.load(r)
            if user.get("id") != number or user.get("state") != "active":
                return "inactive"
            if REQUIRE_2FA and user.get("two_factor_enabled") is not True:
                return "two_factor"
            if DENY_EXTERNAL and user.get("external") is not False:
                return "external"
            return None
        except NO_ANSWER as e:
            if isinstance(e, urllib.error.HTTPError) and e.code in (401, 403):
                if lacks_scope(e):
                    log(f"GitLab refuses to answer about the account (HTTP {e.code}): {SCOPES}")
                    return "setup"
                log(f"GitLab refuses to answer about the account (HTTP {e.code}), and not because of a missing scope")
            return "no_answer"
        finally:
            try:
                body = urllib.parse.urlencode({"client_id": self.client, "token": token}).encode()
                http_client.open(urllib.request.Request(self.url + "/oauth/revoke", body), timeout=10).close()
            except NO_ANSWER as e:
                log(f"personal token could not be revoked, it runs out by itself: {type(e).__name__}")


class Code:
    """No identity provider: whoever holds a fresh one-time code may enrol. There is nobody to ask later on."""

    def owns(self, subject):
        return subject.startswith("code:")

    def check(self, subject):
        return self.owns(subject)


provider = {"gitlab": GitLab, "code": Code}[MODE]()
confirmed = {}  # subject -> monotonic time of the last good answer, in memory only


def blocked_ports():
    """Ports blocked by the operator, or None if that cannot be determined."""
    try:
        return set(os.listdir(BLOCKED))
    except OSError:
        return None


def person_blocked(subject, key):
    """Did the operator block this key, or this person on any computer? In doubt: yes. Call with the lock held."""
    ports = blocked_ports()
    if ports is None:
        return True
    for m in db.execute("SELECT id, key FROM machines WHERE subject=? OR key=?", (subject, key)):
        if str(port_of(m["id"])) in ports:
            if m["key"] == key:
                return True
            try:
                with open(f"{BLOCKED}/{port_of(m['id'])}", encoding="utf-8") as f:
                    if f.read().strip() != "computer only":
                        return True
            except (OSError, ValueError):
                return True
    return False


def write_lists():
    """Write only what is valid right now. After a restart that is nothing until the provider has answered."""
    with lock:
        now, routes, keys, blocked = time.time(), {}, {}, blocked_ports()
        for m in db.execute("SELECT * FROM machines WHERE blocked IS NULL AND until>?", (now,)):
            port = port_of(m["id"])
            if blocked is not None and str(port) not in blocked and time.monotonic() - confirmed.get(m["subject"], -GRACE_S) < GRACE_S:
                routes[m["route"]] = keys[m["key"]] = port
        for name, content in (("routes", routes), ("keys", keys)):
            path = f"{DATA}/{name}.json"
            with open(path + ".new", "w", encoding="utf-8") as f:
                json.dump({"valid_until": int(now) + LIST_VALID_S, name: content}, f)
            os.chmod(path + ".new", 0o644)
            os.replace(path + ".new", path)


def check_people():
    with lock:
        subjects = [r[0] for r in db.execute("SELECT DISTINCT subject FROM machines WHERE blocked IS NULL")]
    for subject in subjects:
        asked = time.monotonic()
        answer = provider.check(subject)
        if answer:
            new = asked - confirmed.get(subject, -GRACE_S) >= GRACE_S  # after a restart or a long outage
            confirmed[subject] = asked
            if new:
                write_lists()  # do not let people wait for the next round
        elif answer is False:
            with lock:
                n = db.execute("UPDATE machines SET blocked='not a member' WHERE subject=? AND blocked IS NULL",
                               (subject,)).rowcount
                db.commit()
                confirmed.pop(subject, None)
                for k in [k for k, r in requests.items() if r.get("subject") == subject]:
                    del requests[k]  # open codes of this person
                write_lists()
            log(f"blocked {n} computer(s): person is no longer a member")
        else:
            log("no usable answer from the identity provider, grace period is running")


def clean_up():
    now = time.time()
    with lock:
        for k in [k for k, r in requests.items() if r["until"] < now]:
            del requests[k]
        db.execute("DELETE FROM invites WHERE until<?", (now,))
        blocked = blocked_ports()  # blocked entries stay, they are what keeps key and person out
        if blocked is not None:
            old = [r[0] for r in db.execute("SELECT id FROM machines WHERE until<?", (now - RETENTION_S,))]
            db.executemany("DELETE FROM machines WHERE id=?", [(i,) for i in old if str(port_of(i)) not in blocked])
        db.commit()


def forever(interval, *jobs):
    while True:
        for job in jobs:
            try:
                job()
            except Exception as e:  # keep running; the lists expire on their own if nothing works any more
                log(f"{job.__name__} failed: {type(e).__name__}")
        time.sleep(interval)


class Refused(Exception):
    """args = (HTTP status, message)"""


def new_request(d):
    m = re.fullmatch(r"(ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48,52}={0,2})(?: .*)?", d["key"])
    if not m:
        raise ValueError
    name = re.sub(r"[^\w .'’-]", "", str(d["name"]))[:40].strip() or "Computer"
    request_id, secret = secrets.token_urlsafe(16), secrets.token_urlsafe(32)
    with lock:
        if len(requests) >= REQUESTS_MAX:
            raise Refused(503, "too many enrolments right now")
        requests[request_id] = dict(name=name, key=m[1], secret=sha(secret), until=time.time() + REQUEST_S,
                                    stage="new", tries=0)
    link = f"{ORIGIN}/a/k/{request_id}" if MODE == "gitlab" else None
    return {"request": request_id, "secret": secret, "mode": MODE, "link": link}


def redeem(r, code):
    """Check the code. Returns (subject, person). Call with the lock held."""
    if MODE == "gitlab":
        if r["stage"] != "waiting":
            raise Refused(409, "not confirmed in the browser yet")
        if not hmac.compare_digest(r["code"], re.sub(r"\D", "", code)):
            raise Refused(403, "wrong code")
        return r["subject"], r["person"]
    wanted = sha(re.sub(r"[^A-Z2-7]", "", code.upper()))
    row = db.execute("SELECT person FROM invites WHERE hash=? AND until>?", (wanted, time.time())).fetchone()
    if not row:
        raise Refused(403, "wrong or expired code")
    db.execute("DELETE FROM invites WHERE hash=?", (wanted,))
    db.commit()
    return "code:" + row["person"], row["person"]


def finish(d):
    with lock:
        request_id = str(d["request"])
        r = requests.get(request_id)
        if not r or r["until"] < time.time() or not hmac.compare_digest(r["secret"], sha(str(d["secret"]))):
            raise Refused(404, "expired")
        r["tries"] += r["stage"] != "new" or MODE == "code"
        if r["tries"] > TRIES:
            del requests[request_id]
            raise Refused(429, "too many attempts")
        subject, person = redeem(r, str(d["code"]))
        del requests[request_id]
    asked, answer = time.monotonic(), provider.check(subject)  # the sign-in may be minutes old. Without the lock: may be slow
    if answer is not True:
        raise Refused(*((503, "GitLab does not answer, please start again") if answer is None else (403, "no longer a member")))
    with lock:
        now = int(time.time())
        old = db.execute("SELECT * FROM machines WHERE key=?", (r["key"],)).fetchone()
        if person_blocked(subject, r["key"]):
            raise Refused(403, "blocked by the operator")
        stale = None
        if old and old["subject"] != subject:
            if provider.owns(old["subject"]):
                raise Refused(403, "this key belongs to somebody else")
            stale, old = old["id"], None
        out = blocked_ports() or ()  # computers blocked by the operator do not use up a place
        others = [m for m in db.execute("SELECT id FROM machines WHERE subject=? AND key!=? AND blocked IS NULL AND until>?",
                                        (subject, r["key"], now)) if str(port_of(m["id"])) not in out]
        if len(others) >= PER_PERSON:
            raise Refused(403, f"at most {PER_PERSON} computers per person")
        # Every refusal above comes before the first change, so none leaves a transaction open.
        if stale:
            # From before a change of AUTH_MODE or GITLAB_URL, valid for nobody now. Never hand on its port or address:
            # a public key proves nothing, and the old computer may still be trying to connect.
            db.execute("DELETE FROM machines WHERE id=?", (stale,))
        path = "/r/" + secrets.token_urlsafe(32)
        keep = bool(old) and old["blocked"] != "left" and d.get("new_address") is not True  # renewal: the phone stays paired
        route = old["route"] if keep else sha(path)
        if old:  # not an INSERT that turns into an UPDATE: that would use up a port number each time
            db.execute("UPDATE machines SET name=?, route=?, since=?, until=?, blocked=NULL WHERE id=?",
                       (r["name"], route, now, now + VALID_S, old["id"]))
            port = port_of(old["id"])
        else:
            port = port_of(db.execute("INSERT INTO machines(subject,person,name,key,route,since,until) VALUES(?,?,?,?,?,?,?)",
                                      (subject, person, r["name"], r["key"], route, now, now + VALID_S)).lastrowid)
        if port > LAST_PORT:
            db.rollback()
            raise Refused(503, "no free port left")
        db.commit()
        confirmed[subject] = asked
        write_lists()
    log(f"computer on port {port} enrolled")
    return {"port": port, "address": None if keep else ORIGIN.replace("https:", "wss:") + path, "hours": VALID_S // 3600}


def leave(d):
    """The computer gives up its own enrolment. It proves itself with the secret path, which only it knows.

    The entry stays until RETENTION_S is over: a thief could sign off and enrol again, and the operator, who knows the old
    port, must still find the person behind it."""
    path = urllib.parse.urlsplit(str(d["address"])).path
    with lock:
        m = db.execute("SELECT id FROM machines WHERE key=?", (str(d["key"]),)).fetchone()
        blocked = blocked_ports()
        if blocked is None or (m and str(port_of(m["id"])) in blocked):
            raise Refused(403, "blocked by the operator")
        now = int(time.time())
        n = db.execute("UPDATE machines SET blocked='left', until=min(until, ?), route=? WHERE route=? AND key=?",
                       (now, sha(secrets.token_urlsafe(32)), sha(path), str(d["key"]))).rowcount
        db.commit()
        write_lists()
    return {"removed": n}


HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
           "Content-Security-Policy": pages.POLICY}
brand, brand_problem = pages.load_brand(BRANDING)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "relay", "", 15

    def log_message(self, *args):
        pass  # request lines contain secrets

    def send(self, status, text, content_type="text/html; charset=utf-8", **headers):
        body = text.encode()
        self.send_response(status)
        extra = {k.replace("_", "-"): v for k, v in headers.items()}
        for k, v in {**HEADERS, "Content-Type": content_type, "Content-Length": str(len(body)), **extra}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def page(self, page, **headers):
        status, text, policy = page
        self.send(status, text, Content_Security_Policy=policy, **headers)

    def message(self, key):
        url = provider.url + "/-/profile/two_factor_auth" if MODE == "gitlab" else None
        self.page(pages.message(brand, self.language(), key, url))

    def language(self):
        return pages.language(self.headers.get("Accept-Language"))

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/a/health":
            return self.send(200, "ok", "text/plain")
        if url.path == "/a/client-config":
            try:
                with open(CA_FILE, encoding="utf-8") as f:
                    ca = " ".join(f.read().split()[:2])
            except OSError:
                return self.send(503, "host CA missing", "text/plain")
            return self.send(200, f"GATEWAY={urllib.parse.urlsplit(ORIGIN).hostname}\nHOST_CA={ca}\nPROFILE={PROFILE}\n", "text/plain")
        if MODE == "gitlab":
            if m := re.fullmatch(r"/a/k/([\w-]{22})(/continue)?", url.path):
                return self.confirm(m[1], bool(m[2]))
            if url.path == "/a/callback":
                return self.callback(dict(urllib.parse.parse_qsl(url.query)))
        self.message("nothing")

    def confirm(self, request_id, go):
        with lock:
            r = requests.get(request_id)
            if not r or r["until"] < time.time() or r["stage"] != "new":
                return self.message("expired")
            cookie = self.cookie()  # set by the warning below. A link that skips it ends up there
            go = bool(go and cookie and r.get("cookie") and hmac.compare_digest(sha(cookie), r["cookie"]))
            cookie = secrets.token_urlsafe(32)
            r["cookie"] = sha(cookie)
            if go:
                r.update(state=secrets.token_urlsafe(32), nonce=secrets.token_urlsafe(32),
                         verifier=secrets.token_urlsafe(48))
                location = provider.login_url(r)
        set_cookie = f"__Host-v={cookie}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={REQUEST_S}"
        if go:
            return self.send(303, "", Location=location, Set_Cookie=set_cookie)
        self.page(pages.confirm(brand, self.language(), r["name"], f"/a/k/{request_id}/continue"), Set_Cookie=set_cookie)

    def cookie(self):
        m = re.search(r"(?:^|;\s*)__Host-v=([\w-]{43})", self.headers.get("Cookie", ""))
        return m and m[1]

    def callback(self, q):
        cookie = self.cookie()
        with lock:
            r = next((x for x in requests.values()
                      if x.get("state") and hmac.compare_digest(x["state"].encode(), q.get("state", "").encode())), None)
            good = (r and r["stage"] == "new" and r["until"] > time.time() and cookie
                    and hmac.compare_digest(sha(cookie), r["cookie"]))
            if good:
                r["stage"] = "checking"
        if good and q.get("error") == "invalid_scope":
            r["stage"] = "failed"
            log(f"GitLab refuses the sign-in: {SCOPES}")
            return self.message("setup")
        if not good or "code" not in q:
            return self.message("cancelled")
        try:
            subject, person, refusal = provider.person(q["code"], r)
        except Exception as e:
            r["stage"] = "failed"
            log(f"sign-in failed: {type(e).__name__}")
            return self.message("failed")
        if refusal:
            r["stage"] = "failed"
            log(f"sign-in refused: {refusal}")
            return self.message(refusal)
        code = f"{secrets.randbelow(10**8):08d}"
        with lock:
            r.update(subject=subject, person=person, code=code, stage="waiting")
        self.page(pages.show_code(brand, self.language(), r["name"], code))

    def do_POST(self):
        action = {"/a/new": new_request, "/a/finish": finish, "/a/leave": leave}.get(self.path)
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not action:
                raise Refused(404, "not found")
            if not 0 < length < 4096:
                raise ValueError
            status, answer = 200, action(json.loads(self.rfile.read(length)))
        except Refused as e:
            status, answer = e.args[0], {"error": e.args[1]}
        except (ValueError, KeyError, TypeError, AttributeError):
            status, answer = 400, {"error": "invalid request"}
        self.send(status, json.dumps(answer), "application/json")


if __name__ == "__main__":
    if brand_problem:
        log(f"branding is not used, the page stays neutral: {brand_problem}")
    write_lists()
    threading.Thread(target=forever, args=(CHECK_S, check_people, clean_up), daemon=True).start()
    # A thread of its own: asking about many people can take longer than a list is valid if GitLab is slow.
    threading.Thread(target=forever, args=(WRITE_S, write_lists), daemon=True).start()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("ENROLL_PORT", 7100))), Handler)
    server.serve_forever()
