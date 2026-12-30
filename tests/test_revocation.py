"""Whoever lost access does not come back by a detour. Each check failed before the matching fix."""
import json
import os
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
    ok("M1 the person's other computer stays connected", wait_for(lambda: g.ports() == {desktop["port"]}, 3) and not time.sleep(1.5) and g.ports() == {desktop["port"]})
    person(8)
    ok("M1 other people are not affected", enrol(4)[0] == 200)
    person(7)
    g.admin("unblock", str(laptop["port"]), "--person-only")
    ok("M1 after unblocking the person: new computer yes, the blocked one no", enrol(3)[0] == 200 and enrol(1)[0] == 403)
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
    return port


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
    ok("the page with the code warns as well", "Only if you started this" in browser.page)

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
    fake["user"] = {}


try:
    for test in (test_block, test_removed_person, test_changed_provider, test_lesser, test_account_rules):
        try:
            test()
        except Exception as e:  # against an old copy the rest should still run
            ok(f"{test.__name__} stopped: {type(e).__name__}: {e}", False)
        fake.update(member=200, cut=(), refuse=(), user={}, state="active", nonce=None)
finally:
    stop(*(g.process for g in gateways))
ok.finish()
