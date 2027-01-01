"""Enrolment in both modes, against a fake GitLab with invented people. Takes about a minute."""
import json
import os
import re
import time

from fake_gitlab import Gateway, browser, enrol, fake, finish, http_call, key, new
from helper import Checks, stop, wait_for

ok = Checks()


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
            ("membership has ended", "expires", "2020-01-01", 403), ("GitLab fails during sign-in", "member", 500, 503),
            ("other application", "aud", "other", 502), ("other issuer", "iss", "http://evil.example", 502), ("wrong nonce", "nonce", "wrong", 502)]:
        before, fake[name] = fake[name], value
        r = new(2)
        status, code = browser(r)
        fake[name] = before
        if status in (403, 503):   # the page must give the real reason: an outage is not a missing permission
            ok(f"reason on the page: {what}", ("GitLab did not answer" if status == 503 else "not enabled yet") in browser.page)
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
    ok("page with the code: only there a script, and only this one", "script-src 'sha256-" in browser.headers["Content-Security-Policy"] and browser.page.count("<script") == 1)
    status, page, headers = http_call("/a/k/" + new(3)["request"], **{"Accept-Language": "de-AT,de;q=0.9"})
    ok("every other page: no script, policy as before, German on request", status == 200 and headers["Content-Security-Policy"] == "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'" and "<script" not in page and "<html lang=de>" in page)
    ok("answers without a page keep the strict policy", "script-src" not in http_call("/a/health")[2]["Content-Security-Policy"])
    ok("computer name is harmless in the page", "<script" not in http_call("/a/k/" + new(3, "<script>x")["request"])[1])
    ok("broken requests: 400", [http_call("/a/new", d)[0] for d in ({}, {"key": "ssh-rsa A", "name": "x"}, [])] == [400] * 3)
    ok("client configuration", http_call("/a/client-config")[1] == "GATEWAY=127.0.0.1\nHOST_CA=ssh-ed25519 AAAAfake\nPROFILE=orca\n")

    fake["sub"] = 8  # a block takes all computers of a person, so this one belongs to somebody else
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

    fake.update(sub=7, member=500)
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
    g.start(WRITE_S=60, CHECK_S=60)
    ok("restart: valid again as soon as GitLab has answered, not at the next round", wait_for(lambda: g.ports() == {20101}, 3))
    g.start()
    wait_for(lambda: g.ports() == {20101}, 3)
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


def test_branding(g):
    """The service starts and enrols whatever is in the branding directory."""
    os.mkdir(g.etc + "/branding")
    colours = '"background":"#ffffff","text":"#000000","accent":"#0b57d0","accent_text":"#ffffff","background_dark":"#000000","text_dark":"#ffffff","accent_dark":"#0b57d0","accent_dark_text":"#ffffff"'
    for what, content, wanted in (("good", '{"name": "Our relay", %s}' % colours, "Our relay</title>"), ("broken", '{"name": ', "Relay</title>"), ("harmful", '{"name": "x", "accent": "</style><script>"}', "Relay</title>")):
        g.write("branding/branding.json", content)
        g.start(BRANDING_DIR=g.etc + "/branding")
        r = new(4)
        status, code = browser(r)
        ok(f"branding {what}: page as expected, enrolment works", status == 200 and wanted in browser.page and browser.page.count("<script") == 1 and finish(r, code)[0] == 200)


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
    test_branding(gateways[0])
    stop(gateways[0].process)
    test_code(gateways[1])
finally:
    stop(*(g.process for g in gateways))
ok.finish(78)
