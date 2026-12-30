"""The filter of the macOS client against the broker of the gateway: both have to reach the same verdict, on fixed cases and on random ones.
Nothing listens, nothing connects.   test_macos_filter.py [number of random cases] [seed]"""
import asyncio
import base64
import importlib.util
import json
import os
import random
import struct
import subprocess
import sys

from helper import GATEWAY, HELLO, ROOT, Checks, mask

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("broker", GATEWAY + "/broker.py")
broker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broker)
broker.log = lambda message: None
KEY, CIPHERS = b"\1\2\3\4", {"framing": [2], "payloadKinds": ["text", "binary"], "ciphers": ["aes-256-gcm", "xsalsa20-poly1305"]}


def frame(op, data=b"", fin=True, key=KEY, rsv=0, length=None):
    n = len(data) if length is None else length
    bit, head = 0x80 if key else 0, bytes([(0x80 if fin else 0) | rsv | op])
    head += bytes([bit | n]) if n < 126 else bytes([bit | 126]) + struct.pack("!H", n) if n < 65536 else bytes([bit | 127]) + struct.pack("!Q", n)
    return head + (key + mask(data, key) if key else data)


def sealed(op, length=100, version=2, direction=0, kind=None, last=0, number=0):
    data = b"invented-sid" + bytes([version, direction, op - 1 if kind is None else kind, last]) + struct.pack("!Q", number)
    data += bytes((i * 37 + 11) % 256 for i in range(length - 24))
    return base64.b64encode(data) if op == 1 else data


def hello(**changes):
    return json.dumps({k: v for k, v in {**HELLO, **changes}.items() if v is not ...}).encode()


GOOD, TEXT, BINARY, LONG = frame(1, hello()), sealed(1), sealed(2), sealed(1, 200)
OLD = json.dumps({"type": "e2ee_hello", "publicKeyB64": base64.b64encode(bytes(32)).decode()}).encode()
READABLE = b'{"id":"1","deviceToken":"' + b"x" * 200 + b'"}'
cases = []


def case(name, kind, data, wanted):
    cases.append({"name": name, "kind": kind, "in": data.hex(), "wanted": wanted})


for name, data in {
    "version 1": hello(v=1), "version 3": hello(v=3), "version as text": hello(v="2"), "version 2.0": hello(v=2.0), "version true": hello(v=True),
    "version null": hello(v=None), "no version": hello(v=...), "extra field": hello(deviceToken="invented"), "other type": hello(type="hello"),
    "transport relay": hello(context={"transport": "relay"}), "context is a list": hello(context=["direct"]), "key is a number": hello(clientPublicKeyB64=5),
    "nonce missing": hello(clientNonceB64=...), "list": b"[2]", "no JSON": b"hi", "empty": b"", "old protocol": OLD, "something after it": hello() + b"{}",
    "request with token": b'{"id":"1","deviceToken":"invented","method":"status.get"}', "broken UTF-8": hello()[:-1] + b',"x\xff":1}',
    "version twice, last one 1": hello()[:-1] + b', "v": 1}', "over 4096 bytes": hello(capabilities=["a" * 4100])}.items():
    case("hello: " + name, "up", frame(1, data), "refused")
case("hello: current protocol", "up", GOOD, "passed")
case("hello: umlauts", "up", frame(1, json.dumps({**HELLO, "capabilities": ["ä€"]}, ensure_ascii=False).encode()), "passed")
case("hello: only the known cipher", "up", frame(1, hello(capabilities={**CIPHERS, "ciphers": ["xsalsa20-poly1305"]})), "passed")
for name, data in {"binary": frame(2, hello()), "in pieces": frame(1, hello(), fin=False), "without mask": frame(1, hello(), key=b""), "ping before it": frame(9) + GOOD}.items():
    case("hello: " + name, "up", data, "refused")
for name, data in {
    "text": frame(1, TEXT), "binary": frame(2, BINARY), "text and binary in turn": frame(1, TEXT) + frame(2, BINARY) + frame(1, TEXT),
    "smallest text": frame(1, sealed(1, 82)), "smallest binary": frame(2, sealed(2, 82)), "cut off": frame(1, TEXT)[:9], "70000 bytes": frame(1, sealed(1, 52500)),
    "text in pieces, ping between": frame(1, LONG[:120], fin=False) + frame(9) + frame(0, LONG[120:]), "binary, more follows": frame(2, BINARY, fin=False) + frame(0, b"{}"),
    "ping and pong": frame(9, b"a") + frame(10, b"a"), "other mask": frame(1, TEXT, key=b"\xff\0\x7f\x80")}.items():
    case(name, "up", GOOD + data, "passed")
for name, data in {
    "readable text": frame(1, READABLE), "readable binary": frame(2, READABLE), "short readable binary": frame(2, b'{"id":"1"}'), "second hello": GOOD,
    "old hello": frame(1, OLD), "old hello, binary": frame(2, OLD), "text too short": frame(1, sealed(1, 81)), "binary too short": frame(2, sealed(2, 81)),
    "version 1": frame(2, sealed(2, version=1)), "version 3": frame(1, sealed(1, version=3)), "direction of the computer": frame(2, sealed(2, direction=1)),
    "text marked as binary": frame(1, sealed(1, kind=1)), "binary marked as text": frame(2, sealed(2, kind=0)), "byte 15 set": frame(2, sealed(2, last=1)),
    "Base64, then a space": frame(1, TEXT + b" "), "Base64, then a line break": frame(1, TEXT + b"\n"), "URL Base64": frame(1, TEXT[:40] + b"-_" + TEXT[42:]),
    "padding inside the start": frame(1, b"=" + TEXT[1:]), "start only readable later": frame(1, TEXT[:20] + b"{" + TEXT[21:]), "70000 bytes, last one wrong": frame(1, sealed(1, 52500)[:-1] + b"{"),
    "first piece too short": frame(2, BINARY[:40], fin=False) + frame(0, BINARY[40:]), "tiny pieces": b"".join(frame(0 if i else 2, BINARY[i:i + 1], fin=i == 99) for i in range(100)),
    "piece without a start": frame(0, TEXT), "new message inside another": frame(1, TEXT, fin=False) + frame(1, TEXT), "later piece readable": frame(1, TEXT, fin=False) + frame(0, b"{}"),
    "broken message, then old hello": frame(2, sealed(2, version=1)) + frame(1, OLD), "good message, then old hello": frame(2, BINARY) + frame(1, OLD),
    "without mask": frame(1, TEXT, key=b""), "compression bit": frame(1, TEXT, rsv=0x40), "opcode 3": frame(3, b"x"), "opcode 11": frame(11), "ping too long": frame(9, b"x" * 126),
    "ping in pieces": frame(9, fin=False), "over 64 MiB announced": frame(2, length=64 * 2**20 + 1), "length with the highest bit": b"\x82\xff" + b"\xff" * 8 + KEY}.items():
    case(name, "up", GOOD + data, "refused")
case("close", "up", GOOD + frame(8, b"\x03\xe8"), "closed")
case("nothing follows a close", "up", GOOD + frame(8, b"\x03\xe8") + frame(2, BINARY), "closed")
for name, data, wanted in (("text", frame(1, b'{"open":1}', key=b""), "passed"), ("masked", frame(1, b"x"), "refused"), ("close", frame(8, key=b""), "closed"),
                           ("compression bit", frame(1, b"x", key=b"", rsv=0x40), "refused")):
    case("from Orca: " + name, "down", data, wanted)
LINES = ["Host: relay.example.org", "Upgrade: websocket", "Connection: upgrade", "Sec-WebSocket-Key: " + base64.b64encode(bytes(16)).decode(), "Sec-WebSocket-Version: 13"]
for name, lines, first, wanted in (
        ("good", LINES, "GET / HTTP/1.1", "passed"), ("compression and unknown headers are dropped", LINES + ["Sec-WebSocket-Extensions: permessage-deflate", "X-Forwarded-For: 192.0.2.1", "Cookie: a=b"], "GET / HTTP/1.1", "passed"),
        ("other path", LINES, "GET /secret HTTP/1.1", "refused"), ("POST", LINES, "POST / HTTP/1.1", "refused"), ("HTTP/1.0", LINES, "GET / HTTP/1.0", "refused"),
        ("no upgrade", LINES[:1] + LINES[2:], "GET / HTTP/1.1", "refused"), ("no key", LINES[:3] + LINES[4:], "GET / HTTP/1.1", "refused"), ("version 8", LINES[:4] + ["Sec-WebSocket-Version: 8"], "GET / HTTP/1.1", "refused"),
        ("body", LINES + ["Content-Length: 5"], "GET / HTTP/1.1", "refused"), ("chunked", LINES + ["Transfer-Encoding: chunked"], "GET / HTTP/1.1", "refused"),
        ("host twice", LINES + ["Host: other.example.org"], "GET / HTTP/1.1", "refused"), ("folded line", LINES + [" more"], "GET / HTTP/1.1", "refused"),
        ("single line feed", LINES + ["X: a\nY: b"], "GET / HTTP/1.1", "refused"), ("space before the colon", LINES + ["X : a"], "GET / HTTP/1.1", "refused")):
    case("request: " + name, "request", ("\r\n".join([first, *lines]) + "\r\n\r\n").encode(), wanted)
# The filter alone knows these: a cipher changes the format of everything after the hello, so an unknown one is refused right away
for name, ciphers in (("AES", ["aes-256-gcm"]), ("AES and the known one", CIPHERS["ciphers"]), ("not a list", "aes-256-gcm")):
    case("filter only: offers " + name, "up", frame(1, hello(capabilities={**CIPHERS, "ciphers": ciphers})) + frame(2, BINARY), "refused")


class Sink:
    def __init__(self):
        self.data = b""

    def write(self, data):
        self.data += data

    async def drain(self):
        pass


async def ask_broker(c):
    reader, writer, closed = asyncio.StreamReader(limit=2**24), Sink(), asyncio.Event()
    reader.feed_data(bytes.fromhex(c["in"]))
    reader.feed_eof()
    try:
        if c["kind"] == "down":
            await broker.downstream(reader, writer, closed)
            return "closed"
        if not await broker.pass_hello(reader, Sink(), writer):
            return "refused"
        await broker.upstream(reader, writer, closed)
        return "closed"
    except asyncio.IncompleteReadError:
        return "passed"  # everything so far was allowed
    except broker.Violation:
        return "refused"


def ask_filter(some):
    answer = subprocess.run(["/usr/bin/perl", HERE + "/macos_filter_rules.pl"], input=json.dumps(some).encode(), stdout=subprocess.PIPE, check=True, env=os.environ | {"POCKET_RELAY_SOURCE": ROOT})
    answers = json.loads(answer.stdout)
    assert len(answers) == len(some)
    return answers


def random_case(r):
    first = dict(HELLO)
    if r.random() < .15:
        first[r.choice(list(first))] = r.choice([1, 2, "2", None, [], {}, "x", 2.0, True, {"transport": "direct"}])
    data = frame(1 if r.random() < .97 else 2, json.dumps(first).encode(), fin=r.random() < .98, key=r.randbytes(4))
    for _ in range(r.randrange(6)):
        op, x = r.choice([0, 0, 1, 1, 1, 2, 2, 8, 9, 10, 3]), r.random()
        content = sealed(op, r.randrange(78, 260), number=r.randrange(9)) if op in (1, 2) and x < .8 else base64.b64encode(r.randbytes(r.randrange(200))) if x < .93 else r.randbytes(r.randrange(1, 150))
        data += frame(op, content[:125] if op >= 8 and r.random() < .9 else content, fin=r.random() < .7, key=r.randbytes(4) if r.random() < .97 else b"", rsv=0x40 if r.random() < .02 else 0)
    if r.random() < .2:
        data = data[:r.randrange(len(data))]
    if r.random() < .2 and data:
        i = r.randrange(len(data))
        data = data[:i] + r.randbytes(1) + data[i + 1:]
    return {"kind": "up", "in": data.hex()}


async def main():
    ok = Checks()
    for c, answer in zip(cases, ask_filter(cases)):
        verdict, _, out = answer.partition(" ")
        same = c["kind"] == "request" or c["name"].startswith("filter only") or await ask_broker(c) == c["wanted"]
        intact = True
        sent = bytes.fromhex(c["in"])
        if c["kind"] == "up" and verdict != "refused" and sent.startswith(GOOD):  # after the hello, every byte arrives as it was sent
            raw = bytes.fromhex(out)
            n = int.from_bytes(raw[2:4], "big")
            after = raw[8 + n:]
            intact = json.loads(mask(raw[8:8 + n], raw[4:8])) == HELLO and (after == sent[len(GOOD):] or verdict == "closed" and sent[len(GOOD):].startswith(after) and len(after) == 8
                                                                              or c["name"] == "cut off" and after == b"")
        ok(c["name"] + ": " + c["wanted"], verdict == c["wanted"] and same and intact)
    request = bytes.fromhex(ask_filter([c for c in cases if "dropped" in c["name"]])[0].split()[1])
    ok("request: nothing of it is left", not any(w in request for w in (b"deflate", b"192.0.2.1", b"Cookie")))

    number, seed = int(sys.argv[1]) if len(sys.argv) > 1 else 3000, int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10**9)
    r = random.Random(seed)
    some, verdicts, different = [random_case(r) for _ in range(number)], {}, []
    for c, answer in zip(some, ask_filter(some)):
        verdict, theirs = answer.split(" ")[0], await ask_broker(c)
        if theirs == "passed" and verdict == "refused":  # cut off: the filter may refuse earlier if the broker does so with more bytes
            theirs = await ask_broker({**c, "in": c["in"] + "00" * 70000})
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
        if theirs != verdict:
            different.append(f"broker {theirs}, filter {answer[:40]}: {c['in'][:80]}")
    print(f"      seed {seed}: {verdicts}", *different[:5], sep="\n      ")
    ok(f"{number} random cases: filter and broker agree", not different and sum(verdicts.values()) == number and len(verdicts) == 3)
    ok.finish(100)


asyncio.run(main())
