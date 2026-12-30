#!/usr/bin/env python3
"""Broker: maps a secret path to one computer and checks what the phone sends there.

Runs behind nginx on 127.0.0.1. Logs counters only: never paths, addresses or content.

PROFILE=orca       The first message must be a protocol v2 pairing hello; it is validated, re-serialised and only then
                   forwarded. Every later message must look like an encrypted v2 message, so readable JSON never follows.
PROFILE=websocket  WebSocket connections are passed on unchecked. The tool on the computer has to authenticate its users.

ROUTES is JSON: {"valid_until": <unix time>, "routes": {"<sha256 of path>": <port>}}. It is read for every connection
and every few seconds afterwards. A missing, broken or expired file means: no routes.
"""
import asyncio
import base64
import collections
import hashlib
import json
import os
import re
import struct
import time

PORT = int(os.environ.get("BROKER_PORT", 7000))
ROUTES = os.environ.get("ROUTES_FILE", "/var/lib/relay/routes.json")
BLOCKED = os.environ.get("BLOCKED_DIR", "/etc/relay/blocked")
PROFILE = os.environ.get("PROFILE", "orca")
PER_MACHINE = int(os.environ.get("PHONES_PER_MACHINE", 10))
EXTRA_FIELDS = set(os.environ.get("HELLO_EXTRA_FIELDS", "").replace(",", " ").split())

HELLO_TIMEOUT, HEADER_MAX, HELLO_MAX, MESSAGE_MAX, CHUNK, RECHECK_S = 10, 16384, 4096, 64 * 2**20, 65536, 3
HELLO_FIELDS = {"type", "v", "clientPublicKeyB64", "clientNonceB64", "capabilities", "context"}
BASE64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
counters, active = collections.Counter(), collections.Counter()


class Violation(Exception):
    """The peer sent something that is not allowed here."""


class HelloRejected(Exception):
    """The hello was refused. args = (counter name, close reason shown to the client)."""


def log(message):
    print(message, flush=True)


def lookup(path):
    """Return the port for a path, or None. Every doubt counts as None."""
    try:
        with open(ROUTES, encoding="utf-8") as f:
            data = json.load(f)
        if not 0 < data["valid_until"] - time.time() <= 600:  # expired, or written before the clock was set back
            return None
        port = data["routes"].get(hashlib.sha256(path.encode()).hexdigest())
        if type(port) is not int or not 20000 <= port < 30000 or str(port) in os.listdir(BLOCKED):
            return None
        return port
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


async def read_frame_header(reader, masked):
    """Read one WebSocket frame header: (raw bytes, fin, opcode, length, mask)."""
    raw = await reader.readexactly(2)
    length = raw[1] & 0x7F
    if raw[0] & 0x70 or bool(raw[1] & 0x80) != masked:
        raise Violation
    if length >= 126:
        extended = await reader.readexactly(2 if length == 126 else 8)
        raw += extended
        length = int.from_bytes(extended, "big")
    mask = await reader.readexactly(4) if masked else b""
    fin, opcode = bool(raw[0] & 0x80), raw[0] & 0x0F
    if opcode not in (0, 1, 2, 8, 9, 10) or length > MESSAGE_MAX or (opcode >= 8 and (length > 125 or not fin)):
        raise Violation
    return raw + mask, fin, opcode, length, mask


def check_hello(text):
    """Validate the hello and serialise it again, so duplicate keys are gone. Inside context, only transport is checked."""
    try:
        hello = json.loads(text)
    except (ValueError, RecursionError):
        hello = None
    if not isinstance(hello, dict) or hello.get("type") != "e2ee_hello":
        raise HelloRejected("no hello", "Expected an Orca pairing hello")
    version = hello.get("v")
    if type(version) is int and version > 2:
        raise HelloRejected(f"newer protocol v{min(version, 99)}", "Gateway is older than this app: update the gateway")
    if type(version) is not int or version != 2:
        raise HelloRejected("old protocol", "Please update the Orca app")
    unknown = set(hello) - HELLO_FIELDS - EXTRA_FIELDS
    if unknown:
        names = ", ".join(sorted(re.sub(r"\W", "?", str(n))[:32] for n in unknown)[:5])
        log(f"hello rejected, unknown fields: {names}. See HELLO_EXTRA_FIELDS in docs/configuration.md")
        raise HelloRejected("unknown hello fields", "Gateway does not know this app version: update the gateway")
    context = hello.get("context")
    if (HELLO_FIELDS - set(hello) or not isinstance(context, dict) or context.get("transport") != "direct"
            or not isinstance(hello["clientPublicKeyB64"], str) or not isinstance(hello["clientNonceB64"], str)):
        raise HelloRejected("malformed hello", "Malformed pairing hello")
    return json.dumps(hello, separators=(",", ":")).encode()


def unmask(data, mask):
    return bytes(b ^ mask[i % 4] for i, b in enumerate(data))


def client_text_frame(data):
    mask, n = os.urandom(4), len(data)
    length = bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack("!H", n)
    return b"\x81" + length + mask + unmask(data, mask)


def is_sealed(start, opcode):
    """Bytes 12 to 15 of an encrypted v2 message from a phone: version 2, direction 0, kind (0 text, 1 binary), 0."""
    try:
        data = base64.b64decode(start, validate=True) if opcode == 1 else start
    except ValueError:
        return False
    return data[12:16] == bytes([2, 0, opcode - 1, 0])


async def upstream(reader, writer, closed):
    """Phone to computer. The start of each message is checked before any of it is passed on; text must be Base64 to the
    end, which is checked under the mask without copying the message."""
    message = None
    while not closed.is_set():
        raw, fin, opcode, length, mask = await read_frame_header(reader, True)
        if opcode < 8:
            if (opcode == 0) != (message is not None):
                raise Violation
            message = message or opcode
        allowed = [bytes({c ^ m for c in BASE64}) for m in mask] if opcode < 8 and message == 1 else None
        pos = 0
        if opcode in (1, 2):  # a message starts; the smallest sealed one has 82 bytes, 112 characters as Base64
            if length < (112 if opcode == 1 else 82):
                raise Violation
            start = await reader.readexactly(24 if opcode == 1 else 16)
            if not is_sealed(unmask(start, mask), opcode):
                raise Violation
            raw, pos = raw + start, len(start)
        writer.write(raw)
        while pos < length:
            part = await reader.readexactly(min(CHUNK, length - pos))
            if allowed and any(part[(k - pos) % 4::4].translate(None, allowed[k]) for k in range(4)):
                raise Violation
            if closed.is_set():
                return
            writer.write(part)
            pos += len(part)
            await writer.drain()
        await writer.drain()
        if opcode == 8:
            return
        if opcode < 8 and fin:
            message = None


async def downstream(reader, writer, closed):
    """Computer to phone. Once the computer closes, nothing goes up any more."""
    while True:
        raw, _, opcode, length, _ = await read_frame_header(reader, False)
        if opcode == 8:
            closed.set()
        writer.write(raw)
        while length:
            part = await reader.readexactly(min(CHUNK, length))
            writer.write(part)
            length -= len(part)
            await writer.drain()
        await writer.drain()
        if opcode == 8:
            return


async def pump(reader, writer):
    """Profile websocket: pass everything on, look at nothing."""
    while data := await reader.read(CHUNK):
        writer.write(data)
        await writer.drain()


async def watch(path, port):
    """Ends as soon as the route is gone. This is what cuts connections that are already open."""
    while lookup(path) == port:
        await asyncio.sleep(RECHECK_S)
    counters["cut: route gone"] += 1


async def refuse(writer, status):
    writer.write(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()


async def close(writer, code, reason):
    body = struct.pack("!H", code) + reason.encode()[:123]
    writer.write(bytes([0x88, len(body)]) + body)
    await writer.drain()


async def relay(path, port, reader, writer, up_reader, up_writer, headers):
    # The secret path is not passed on. Orca: no compression, otherwise the hello could not be read.
    keep = [h for h in headers if PROFILE != "orca" or not h.lower().startswith("sec-websocket-extensions:")]
    up_writer.write(("\r\n".join(["GET / HTTP/1.1"] + keep) + "\r\n\r\n").encode("latin-1"))
    await up_writer.drain()
    answer = await asyncio.wait_for(up_reader.readuntil(b"\r\n\r\n"), HELLO_TIMEOUT)
    writer.write(answer)
    await writer.drain()
    if not answer.startswith(b"HTTP/1.1 101"):
        counters["refused by computer"] += 1
        return
    if PROFILE == "orca" and not await pass_hello(reader, writer, up_writer):
        return
    counters["connected"] += 1
    closed = asyncio.Event()
    if PROFILE == "orca":
        directions = upstream(reader, up_writer, closed), downstream(up_reader, writer, closed)
    else:
        directions = pump(reader, up_writer), pump(up_reader, writer)
    tasks = [asyncio.create_task(t) for t in (*directions, watch(path, port))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        closed.set()
        for t in tasks:
            t.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
    if any(isinstance(r, Violation) for r in results):
        counters["cut: forbidden message"] += 1


async def pass_hello(reader, writer, up_writer):
    """Admit the first message or close the connection with a reason. Returns whether it was admitted."""
    try:
        async with asyncio.timeout(HELLO_TIMEOUT):
            _, fin, opcode, length, mask = await read_frame_header(reader, True)
            if opcode != 1 or not fin or length > HELLO_MAX:
                raise HelloRejected("no hello", "Expected an Orca pairing hello")
            hello = check_hello(unmask(await reader.readexactly(length), mask))
    except HelloRejected as e:
        counters[e.args[0]] += 1
        await close(writer, 4001, e.args[1])
        return False
    up_writer.write(client_text_frame(hello))
    await up_writer.drain()
    return True


async def serve(reader, writer):
    up_writer = port = None
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HELLO_TIMEOUT)
        lines = head[:-4].decode("latin-1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        target = lookup(path) if method == "GET" else None
        if target is None or active[target] >= PER_MACHINE:
            counters["unknown path" if target is None else "too many connections"] += 1
            await refuse(writer, "404 Not Found")
            return
        port = target
        active[port] += 1
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 5)
        except (OSError, TimeoutError):
            counters["computer not connected"] += 1
            await refuse(writer, "503 Service Unavailable")
            return
        await relay(path, port, reader, writer, up_reader, up_writer, lines[1:])
    except (OSError, ValueError, TimeoutError, Violation, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        counters["aborted"] += 1
    finally:
        if port:
            active[port] -= 1
        if up_writer:
            up_writer.transport.abort()
        writer.close()


async def report():
    last = None
    while True:
        await asyncio.sleep(60)
        line = json.dumps(dict(counters) | {"open": sum(active.values())})
        if line != last:
            log(line)
            last = line


async def main():
    server = await asyncio.start_server(serve, "127.0.0.1", PORT, limit=HEADER_MAX)
    reporter = asyncio.create_task(report())
    async with server:
        await server.serve_forever()
    reporter.cancel()


if __name__ == "__main__":
    if PROFILE not in ("orca", "websocket"):
        raise SystemExit("PROFILE must be orca or websocket")
    asyncio.run(main())
