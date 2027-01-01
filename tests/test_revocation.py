"""Whoever lost access does not come back by a detour. Most checks failed before the matching fix."""
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

from fake_gitlab import GITLAB, Gateway, browser, enrol, fake, finish, http_call, key, new, revoked
from helper import GATEWAY, Checks, stop, wait_for

ok = Checks()
gateways = []


def gateway(mode="gitlab", **settings):
    stop(*(g.process for g in gateways))
    gateways.append(Gateway(mode))
    gateways[-1].start(**settings)
    return gateways[-1]


def person(n):
    fake["sub"] = n


def invite(g, name="owner"):
    return g.admin("invite", name).stdout.split("\n\n")[1].strip()


def test_block():
    g = gateway()
    person(7)
    laptop, desktop = enrol(1)[1], enrol(2)[1]
    g.admin("block", str(laptop["port"]))
    left = http_call("/a/leave", {"address": laptop["address"], "key": key(1)})
    ok("M1 a blocked computer cannot sign off", left[0] == 403)
    ok("M1 a blocked computer with an open GitLab session gets no new port", enrol(1)[0] == 403)
    ok("M1 nor with a new key", enrol(3)[0] == 403)
    ok("M1 the person's other computer is cut off as well", wait_for(lambda: not g.ports(), 3) and g.lookup(key(2)) == "")
    person(8)
    ok("M1 other people are not affected", enrol(4)[0] == 200)
    person(7)
    g.admin("unblock", str(laptop["port"]), "--person-only")
    ok("M1 after unblocking the person: new computer yes, the blocked ones no", enrol(3)[0] == 200 and enrol(1)[0] == 403 and enrol(2)[0] == 403)
    g.admin("unblock", str(desktop["port"]))
    ok("M1 the other computer comes back when it is unblocked, the first one does not", wait_for(lambda: desktop["port"] in g.ports(), 3) and laptop["port"] not in g.ports())
    g.start(RETENTION_S=0, VALID_S=1)
    enrol(5)
    time.sleep(3)
    listing = g.admin("list").stdout
    ok("M1 a blocked entry is kept, however old", str(laptop["port"]) in listing)

    g = gateway("code")
    r = finish(new(1), invite(g))[1]
    g.admin("block", str(r["port"]))
    http_call("/a/leave", {"address": r["address"], "key": key(1)})
    ok("M1 mode code: blocked, even with a fresh code and a new key", finish(new(1), invite(g))[0] == 403 and finish(new(2), invite(g))[0] == 403)
    ok("M1 mode code: other people are not affected", finish(new(3), invite(g, "bob"))[0] == 200)


def test_stolen_laptop():
    """The thief signs off and enrols again before the operator blocks the only port they know."""
    g = gateway()
    person(7)
    before = enrol(1)[1]
    http_call("/a/leave", {"address": before["address"], "key": key(1)})
    after = enrol(2)[1]
    ok("theft: signed off and enrolled again on another port", after["port"] != before["port"] and g.ports() == {after["port"]})
    person(8)
    other = enrol(4)[1]["port"]
    person(7)
    result = g.admin("block", str(before["port"]))
    ok("theft: blocking the old port reports the new one", result.returncode == 0 and str(after["port"]) in result.stdout)
    ok("theft: the new port is cut off, other people are not", g.lookup(key(2)) == "" and wait_for(lambda: g.ports() == {other}, 3))
    ok("theft: no third way in", enrol(3)[0] == enrol(2)[0] == enrol(1)[0] == 403)
    person(9)
    mine = enrol(5)[1]
    http_call("/a/leave", {"address": mine["address"], "key": key(5)})
    ok("signing off and on with the same key: a new address", enrol(5)[1]["address"] not in (None, mine["address"]))
    http_call("/a/leave", {"address": mine["address"], "key": key(5)})

    g.admin("unblock", str(before["port"]))
    shutil.copy(GATEWAY + "/relay-admin", g.etc + "/relay-block")
    result = g.admin(str(before["port"]), script=g.etc + "/relay-block")
    ok("theft: the same under its short name, relay-block", result.returncode == 0 and str(after["port"]) in result.stdout)

    result = g.admin("block", "25555")
    ok("a port nobody has: error, and no claim that anybody was blocked", result.returncode != 0 and "NOBODY" in result.stderr and not result.stdout and "25555" not in os.listdir(g.etc + "/blocked"))
    alive = "echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'"
    for what, ss in (("no tunnel, but a connection that stays open", f"{alive}; [ $1 = -Hltnp ] || echo 'ESTAB 0 0 127.0.0.1:{other} 127.0.0.1:40000 '"),
                     ("a tunnel that only the second look shows", f"{alive}; [ $1 = -Hltnp ] || echo 'LISTEN 0 128 127.0.0.1:{other} 0.0.0.0:*'"),
                     ("ss prints nothing at all", ":"), ("ss prints nothing at the second look", f"[ $1 = -Hltnp ] && {alive}; :"),
                     ("ss fails", "exit 1"), ("ss prints something else", "echo hello")):
        result = g.admin("block", str(other), ss=ss)
        ok(f"block, {what}: error, no success message", result.returncode == 1 and "NOT DONE" in result.stderr and not result.stdout
           and str(other) in os.listdir(g.etc + "/blocked"))
    begin = time.time()
    result = g.admin("block", str(other), ss="exec sleep 60", limit=56)
    ok("block, ss hangs: error within a minute, no success message", time.time() - begin < 55 and result.returncode == 1 and "NOT DONE" in result.stderr and not result.stdout)
    g.admin("unblock", str(other))
    stop(g.process)
    os.rename(g.data + "/relay.db", g.data + "/gone")
    result = g.admin("block", str(other))
    ok("database unreadable: this port is blocked, but no success message", result.returncode != 0 and "NOT DONE" in result.stderr and str(other) in os.listdir(g.etc + "/blocked"))


def test_removed_person():
    g = gateway()
    person(7)
    r = new(1)
    code = browser(r)[1]
    fake["member"] = 404
    ok("M2 removed between sign-in and code: refused", finish(r, code)[0] == 403 and not g.ports())
    fake["member"] = 200
    r = new(1)
    code = browser(r)[1]
    fake["member"] = 500
    ok("M2 GitLab does not answer when the code is typed: refused", finish(r, code)[0] == 503 and not g.ports())
    fake["member"] = 200
    enrol(1)
    r = new(2)
    code = browser(r)[1]
    fake["member"] = 404
    wait_for(lambda: not g.ports(), 4)
    fake["member"] = 200
    ok("M2 removal voids open codes, even if the person returns", finish(r, code)[0] == 404 and not g.ports())


def test_changed_provider():
    g = gateway()
    person(7)
    port = enrol(1)[1]["port"]
    g.mode = "code"
    g.start()
    ok("M3 switched to codes: computers from GitLab are out", not wait_for(lambda: g.ports(), 3))
    g.admin("invite")
    g = gateway()
    enrol(1)
    g.start(GITLAB_URL=GITLAB.replace("127.0.0.1", "localhost"))
    ok("M3 another GitLab: the same number is another person", not wait_for(lambda: g.ports(), 3))
    g = gateway("code")
    finish(new(1), invite(g))
    g.mode = "gitlab"
    g.start()
    ok("M3 switched to GitLab: computers from codes are out", not wait_for(lambda: g.ports(), 3))

    g = gateway()
    enrol(1)
    stop(g.process)
    db = sqlite3.connect(g.data + "/relay.db")
    db.execute("UPDATE machines SET subject=?", (f"gitlab:{GITLAB}:8443:7",))
    db.commit()
    db.close()
    g.start()
    ok("M3 the same host with another port is another GitLab", not wait_for(lambda: g.ports(), 3))
    status, r = enrol(1)
    ok("M3 its people can enrol again with the same key, on a new port and address", status == 200 and r["address"] and r["port"] == 20102 and wait_for(lambda: g.ports() == {20102}, 3))
    g.admin("block", str(r["port"]))
    g.mode = "code"
    g.start()
    ok("M3 a blocked key stays blocked after the change", finish(new(1), invite(g, "alice"))[0] == 403)
    return port


def test_limit():
    g = gateway(MACHINES_PER_PERSON=2)
    person(7)
    first, second = enrol(1)[1], enrol(2)[1]
    g.admin("block", str(first["port"]))
    g.admin("unblock", str(second["port"]))
    ok("limit: a computer blocked by the operator does not use up a place", enrol(3)[0] == 200)
    ok("limit: it still holds for the others", enrol(4)[0] == 403)
    said = g.admin("unblock", str(first["port"])).stdout
    ok("unblock names the computers that are valid as well", f"Still valid as well: {second['port']} " in said and "MACHINES_PER_PERSON" in said)
    person(8)
    port = enrol(5)[1]["port"]
    renewed = [enrol(5)[1]["port"] for _ in range(3)]
    person(9)
    ok("renewals keep their port and use up no other", renewed == [port] * 3 and enrol(6)[1]["port"] == port + 1)

    g = gateway("code")
    finish(new(1), invite(g))
    g.mode = "gitlab"
    g.start(MACHINES_PER_PERSON=1, WRITE_S=60, CHECK_S=60)
    person(7)
    ok("limit: reached by another computer", enrol(2)[0] == 200 and enrol(1)[0] == 403)
    db = sqlite3.connect(g.data + "/relay.db", timeout=0.5)
    try:
        db.execute("BEGIN IMMEDIATE")
        free = True
    except sqlite3.OperationalError:
        free = False
    ok("limit: the refusal leaves the database free for others", free)
    ok("limit: the refusal changes nothing", db.execute("SELECT count(*) FROM machines").fetchone()[0] == 2)
    db.close()


def test_hanging_ps():
    """Two tunnels that are not valid. `ps` hangs for the first one; the second has to end all the same."""
    g = gateway()
    first, second = tunnels = sorted((subprocess.Popen(["sleep", "60"]) for _ in range(2)), key=lambda p: p.pid)
    for p in tunnels:
        os.makedirs(f"{g.etc}/proc/{p.pid}")
        g.write(f"proc/{p.pid}/cgroup", "0::/system.slice/relay-sshd.service\n")
    line = "echo 'LISTEN 0 128 127.0.0.1:%d 0.0.0.0:* users:((\"sshd\",pid=%d,fd=7))'\n"
    g.write("ss", "#!/bin/sh\n" + line % (25551, first.pid) + line % (25552, second.pid))
    g.write("ps", f"#!/bin/sh\n[ \"$4\" != {first.pid} ] || exec sleep 60\necho sshd\n")
    for name in ("ss", "ps"):
        os.chmod(f"{g.etc}/{name}", 0o755)
    enforcer = subprocess.Popen([sys.executable, "-I", GATEWAY + "/relay-admin", "enforce"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                                env={"DATA_DIR": g.data, "ETC_DIR": g.etc, "PROC_DIR": g.etc + "/proc", "PATH": g.etc + ":" + os.environ["PATH"]})
    try:
        ok("ps hangs for one tunnel: the next one is ended all the same", wait_for(lambda: second.poll() is not None, 10) and first.poll() is None)
    finally:
        os.killpg(enforcer.pid, signal.SIGKILL)
        enforcer.wait()
        stop(*tunnels)


def test_lesser():
    g = gateway()
    person(7)
    enrol(1)
    person(8)
    second = enrol(2)[1]["port"]
    fake.update(cut=(7,), refuse=(8,))
    ok("a cut-off answer about one person does not stop the check of others", wait_for(lambda: second not in g.ports(), 3))
    fake.update(cut=(), refuse=())

    person(9)
    r = new(3)
    status, text, headers = http_call(f"/a/k/{r['request']}/continue")
    ok("a link that skips the warning leads to the warning", status == 200 and "Did you just start this yourself" in text)
    browser(new(3))
    ok("the page with the code warns as well", "only if you started this" in browser.page)

    routes = tempfile.mkdtemp()
    with open(routes + "/keys.json", "w") as f:
        json.dump({"valid_until": time.time() + 86400, "keys": {key(1): 20101}}, f)
    os.mkdir(routes + "/blocked")
    out = subprocess.run([sys.executable, "-I", GATEWAY + "/relay-keys", *key(1).split()], capture_output=True, text=True,
                         env={"KEYS_FILE": routes + "/keys.json", "BLOCKED_DIR": routes + "/blocked"}).stdout
    ok("a list that claims to be valid for a day is not believed", out == "")


def test_account_rules():
    gateway()
    person(7)
    ok("rules off: no access to the profile is requested", enrol(1)[0] == 200 and browser.scope == "openid")
    for what, settings in (("nothing set", dict(REQUIRE_2FA=None, DENY_EXTERNAL=None)), ("empty or misspelt", dict(REQUIRE_2FA="", DENY_EXTERNAL="No"))):
        gateway(**settings)
        for problem, user in (("no second factor", {"two_factor_enabled": False, "external": False}), ("external", {"two_factor_enabled": True, "external": True})):
            fake["user"] = user
            status, code = browser(new(2))
            ok(f"rules, {what}: {problem}: refused", status == 403 and not code)
            ok(f"rules, {what}: {problem}: named on the page", {"external": "External accounts"}.get(problem, "two-factor authentication") in browser.page)
    gateway(REQUIRE_2FA="yes", DENY_EXTERNAL="yes")
    revoked.clear()
    good = {"two_factor_enabled": True, "external": False}
    fake["user"] = good
    ok("rules on: account with second factor, not external", enrol(1)[0] == 200 and browser.scope == "openid read_user")
    ok("rules on: the personal token is revoked at once", revoked == ["personal"])
    for what, user in (("no second factor", {**good, "two_factor_enabled": False}), ("external account", {**good, "external": True}),
                       ("field for the second factor missing", {"external": False}), ("field for external missing", {"two_factor_enabled": True}),
                       ("text instead of true", {**good, "two_factor_enabled": "true"}), ("answer about somebody else", {**good, "id": 99}),
                       ("account not active", {**good, "state": "blocked"})):
        fake["user"] = user
        status, code = browser(new(2))
        ok(f"rules on: {what}: refused", status == 403 and not code)
    ok("rules on: token is revoked after a refusal, too", len(revoked) == 8)
    fake.update(user={**good, "two_factor_enabled": False}, member=404)
    status, code = browser(new(2))
    ok("rules on: no second factor and not a member: refused, second factor named first", status == 403 and not code and "two-factor authentication" in browser.page)
    fake.update(user=good, member=404)
    ok("rules on: only not a member: refused", browser(new(2)) == (403, None) and "not enabled yet" in browser.page)
    fake.update(member=200)
    fake.update(user=good, profile=403)
    ok("GitLab application without read_user: refused, and the page says it is a setting", browser(new(2)) == (502, None) and "not set up completely" in browser.page)
    fake.update(why="forbidden")
    ok("GitLab refuses for another reason: not blamed on the setting", browser(new(2)) == (503, None) and "GitLab did not answer" in browser.page)
    fake.update(profile=500, why="insufficient_scope")
    ok("GitLab is down at that moment: an outage, not a setting", browser(new(2)) == (503, None) and "GitLab did not answer" in browser.page)
    fake.update(profile=200)
    ok("GitLab refuses the scopes at once: a setting as well", browser(new(2), error="invalid_scope") == (502, None) and "not set up completely" in browser.page)
    ok("the person cancels: no talk of settings", browser(new(2), error="access_denied") == (400, None) and "not set up" not in browser.page)
    gateways[-1].process.terminate()
    said = gateways[-1].process.stdout.read()
    ok("the log names the missing scope, twice, and no token", said.count("read_user") == 2 and "personal" not in said.replace("personal token could", ""))
    fake["user"] = {}


try:
    for test in (test_block, test_stolen_laptop, test_removed_person, test_changed_provider, test_limit, test_hanging_ps, test_lesser, test_account_rules):
        try:
            test()
        except Exception as e:  # against an old copy the rest should still run
            ok(f"{test.__name__} stopped: {type(e).__name__}: {e}", False)
        fake.update(member=200, cut=(), refuse=(), user={}, state="active", nonce=None)
finally:
    stop(*(g.process for g in gateways))
ok.finish(73)
