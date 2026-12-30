"""Broker against a fake Orca and a fake WebSocket tool: path, protocol version, limits, blocking, and what happens when the route list is unusable."""
import base64
import hashlib
import json
import os
import tempfile
import time

from helper import HELLO, Checks, FakeOrca, Peer, free_port, free_tunnel_port, listens, sealed, service, stop, wait_for

ok, tmp = Checks(), tempfile.mkdtemp()
orca = FakeOrca(free_tunnel_port())  # stands where the end of the tunnel would be
ROUTES, BLOCKED, PATH = tmp + "/routes.json", tmp + "/blocked", "/r/" + "a" * 43
os.mkdir(BLOCKED)


def routes(valid=60, content=None):
    with open(ROUTES + ".new", "w") as f:
        f.write(content if content is not None else json.dumps(
            {"valid_until": time.time() + valid, "routes": {hashlib.sha256(PATH.encode()).hexdigest(): orca.port}}))
    os.replace(ROUTES + ".new", ROUTES)


routes()
port = free_port()
settings = dict(BROKER_PORT=port, ROUTES_FILE=ROUTES, BLOCKED_DIR=BLOCKED, PHONES_PER_MACHINE=3)
broker = service("broker.py", HELLO_EXTRA_FIELDS="reviewed", **settings)


def hello(message, path=PATH):
    """First answer to a first message: 'ready', 'closed <code> <reason>' or the HTTP status."""
    p = Peer.connect(port, path)
    if p.status != "101":
        p.close()
        return p.status
    p.send(2 if isinstance(message, bytes) else 1, message)
    answer = p.receive()
    p.close()
    if not answer:
        return "ended"
    return "ready" if answer[0] == 1 else f"closed {int.from_bytes(answer[1][:2], 'big')} {answer[1][2:].decode()}"


def session():
    p = Peer.connect(port, PATH)
    p.send(1, json.dumps(HELLO))
    assert p.status == "101" and p.receive()[0] == 1
    return p


try:
    assert wait_for(lambda: listens(port))
    ok("current protocol passes", hello(json.dumps(HELLO)) == "ready")
    ok("secret path and compression are not passed on", orca.requests[-1][0] == "GET / HTTP/1.1" and not any("deflate" in h for h in orca.requests[-1]))
    ok("unknown path: 404", hello("", "/r/" + "b" * 43) == "404")
    ok("root path: 404", hello("", "/") == "404")
    old = {k: v for k, v in HELLO.items() if k != "v"}
    ok("old protocol: closed, says to update the app", hello(json.dumps(old)) == "closed 4001 Please update the Orca app")
    ok("version as text is not version 2", hello(json.dumps({**HELLO, "v": "2"})).startswith("closed 4001"))
    ok("newer protocol: says to update the gateway", "update the gateway" in hello(json.dumps({**HELLO, "v": 3})))
    ok("unknown field: says to update the gateway", "update the gateway" in hello(json.dumps({**HELLO, "shiny": 1})))
    ok("field allowed in the configuration passes", hello(json.dumps({**HELLO, "reviewed": 1})) == "ready")
    for what, message in {"missing field": json.dumps({k: v for k, v in HELLO.items() if k != "context"}),
                          "other transport": json.dumps({**HELLO, "context": {**HELLO["context"], "transport": "relay"}}),
                          "binary hello": json.dumps(HELLO).encode(), "no JSON": "hello", "list instead of object": "[]",
                          "deeply nested": "[" * 4000, "hello over 4 KB": json.dumps({**HELLO, "clientNonceB64": "A" * 5000})}.items():
        ok(f"{what}: refused", hello(message).startswith("closed 4001"))
    hello(json.dumps(HELLO).replace('"v": 2', '"v": 1, "v": 2'))
    ok("hello is serialised again, hidden duplicates are gone", orca.hellos[-1].count(b'"v"') == 1)

    def answers(*frames):
        """What comes back for frames after the hello. The fake Orca echoes everything that reaches it.
        answers.cut: did the connection end at once? Silence takes 1.5 s, the regular check of the lists up to 3 s."""
        p, last = session(), time.monotonic()
        try:
            for opcode, data, fin in frames:
                p.send(opcode, data, fin=fin)
        except OSError:
            pass  # already cut
        got = []
        p.sock.settimeout(1.5)
        while (message := p.receive()) is not None:
            got.append(message)
            last = time.monotonic()
        answers.cut = time.monotonic() - last < 0.7
        p.close()
        return got

    for what, message in (("binary", (2, sealed(2))), ("text", (1, sealed(1))), ("large binary", (2, sealed(2, 200_000))),
                          ("smallest binary", (2, sealed(2, 82))), ("smallest text", (1, sealed(1, 82)))):
        ok(f"sealed message passes unchanged: {what}", answers((*message, True)) == [message] and not answers.cut)
    first = sealed(2)
    ok("sealed message in fragments passes", answers((2, first, False), (0, b"more", True)) == [(2, first), (0, b"more")])
    ok("ping passes", answers((9, b"", True), (2, first, True)) == [(9, b""), (2, first)])
    padded = json.dumps(HELLO).encode()
    for what, opcode, data in (("a second hello as text", 1, padded), ("JSON as binary", 2, padded), ("Base64 without the structure", 1, base64.b64encode(padded)),
                               ("other version", 2, sealed(2, version=1)), ("other direction", 2, sealed(2, direction=1)),
                               ("kind does not match the frame", 2, sealed(2, kind=0)), ("too short, binary", 2, sealed(2, 81)), ("too short, text", 1, sealed(1, 81))):
        ok(f"after the hello, not a byte passes and the connection ends at once: {what}", answers((opcode, data, True)) == [] and answers.cut)
    ok("readable text in a later fragment does not pass", answers((1, sealed(1), False), (0, b"{}", True))[1:] == [] and answers.cut)
    ok("after a refused message nothing passes any more", answers((2, first, True), (1, padded, True), (2, first, True)) in ([], [(2, first)]) and answers.cut)

    open_ones = [session() for _ in range(3)]
    ok("connection limit per computer", hello(json.dumps(HELLO)) == "404")
    for p in open_ones:
        p.close()
    ok("limit is released again", wait_for(lambda: hello(json.dumps(HELLO)) == "ready", 5))

    def cut(change):
        """Seconds until an open connection ends after a change, or None."""
        p, start = session(), time.time()
        change()
        ended = p.receive() is None
        p.close()
        return time.time() - start if ended else None

    def recover():
        routes()
        return hello(json.dumps(HELLO)) == "ready"

    marker = f"{BLOCKED}/{orca.port}"
    seconds = cut(lambda: open(marker, "w").close())
    ok(f"block marker cuts an open connection ({seconds and round(seconds, 1)} s)", seconds is not None and seconds < 5)
    ok("blocked: 404", hello("") == "404")
    routes(content="{broken")
    ok("blocked and broken list: 404", hello("") == "404")
    os.remove(marker)
    ok("broken list: 404", hello("") == "404")
    ok("intact list again: works", recover())
    ok("list becomes broken: open connection is cut", cut(lambda: routes(content="{broken")) is not None)
    recover()
    ok("list expires: open connection is cut", cut(lambda: routes(valid=1)) is not None)
    ok("expired list: 404", hello("") == "404")
    recover()
    ok("list disappears: open connection is cut", cut(lambda: os.remove(ROUTES)) is not None)
    ok("no list: 404", hello("") == "404")
    recover()
    os.rmdir(BLOCKED)
    ok("directory of block markers missing: nothing is valid", hello("") == "404")
    os.mkdir(BLOCKED)
    orca.server.close()
    ok("computer not connected: 503", wait_for(lambda: hello("") == "503", 3))

    # Same gateway, profile websocket: content is not checked, everything else stays.
    log = broker
    stop(broker)
    orca = FakeOrca(orca.port)
    broker = service("broker.py", PROFILE="websocket", **settings)
    assert wait_for(lambda: listens(port))
    p = Peer.connect(port, PATH)
    p.send(1, '{"any": "message"}')
    ok("websocket: any first message passes", p.status == "101" and p.receive()[0] == 1 and orca.hellos == [b'{"any": "message"}'])
    p.send(1, "plain text")
    ok("websocket: plain text passes in both directions", p.receive() == (1, b"plain text"))
    ok("websocket: the tool sees neither the path nor a changed request", orca.requests[-1][0] == "GET / HTTP/1.1" and any("deflate" in h for h in orca.requests[-1]))
    open(marker, "w").close()
    ok("websocket: block cuts the open connection", p.receive() is None)
    ok("websocket: blocked: 404", hello("") == "404")
    os.remove(marker)
    ok("websocket: unknown path: 404", hello("", "/r/" + "b" * 43) == "404")
    held = [Peer.connect(port, PATH) for _ in range(3)]
    ok("websocket: connection limit per computer", hello("") == "404")
    for p in held:
        p.close()
    routes(content="{broken")
    ok("websocket: broken list: 404", hello("") == "404")
finally:
    stop(broker)
broker = log
output = broker.stdout.read()
ok("the log names the unknown field", "unknown fields: shiny" in output)
ok("the log contains no path", PATH[3:] not in output)
ok.finish(58)
