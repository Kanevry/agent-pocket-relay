"""Shared by the tests: counting checks, free ports, starting services, a minimal WebSocket peer. Loopback only."""
import atexit
import base64
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

# POCKET_RELAY_SOURCE: run the tests against another copy, for example an older one that has to fail
ROOT = os.environ.get("POCKET_RELAY_SOURCE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATEWAY = ROOT + "/server/gateway"

# Everything temporary goes into one directory, which disappears at the end. KEEP=yes keeps it for a closer look.
tempfile.tempdir = tempfile.mkdtemp()
if os.environ.get("KEEP") != "yes":
    atexit.register(shutil.rmtree, tempfile.tempdir, ignore_errors=True)


class Checks:
    def __init__(self):
        self.total, self.failed = 0, []

    def __call__(self, what, passed):
        self.total += 1
        print(" ok  " if passed else "FAIL ", what, flush=True)
        if not passed:
            self.failed.append(what)

    def finish(self, expected):
        """The number is fixed, so that a check that silently no longer runs is noticed."""
        print(f"{self.total - len(self.failed)} of {self.total} passed")
        if self.total != expected:
            print(f"FAIL  {expected} checks expected")
        sys.exit(bool(self.failed) or self.total != expected)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_tunnel_port():
    """A free port from the range the gateway uses for tunnels. Random, so several test runs can share a machine."""
    for port in random.sample(range(21000, 29900), 100):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass
    raise SystemExit("no free port")


def wait_for(condition, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def listens(port):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def service(script, **env):
    env = {k: str(v) for k, v in env.items() if v is not None} | {"PATH": os.environ["PATH"]}
    return subprocess.Popen([sys.executable, "-I", f"{GATEWAY}/{script}"], env=env, stdout=subprocess.PIPE, text=True)


def stop(*processes):
    for p in processes:
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def mask(data, key):
    return bytes(b ^ key[i % 4] for i, b in enumerate(data))


def frame(opcode, data, fin=True, masked=True):
    n, head = len(data), bytes([(0x80 if fin else 0) | opcode])
    bit = 0x80 if masked else 0
    head += bytes([bit | n]) if n < 126 else bytes([bit | 126]) + struct.pack("!H", n) if n < 65536 else bytes([bit | 127]) + struct.pack("!Q", n)
    if not masked:
        return head + data
    key = os.urandom(4)
    return head + key + mask(data, key)


class Peer:
    """One WebSocket connection, either end."""

    def __init__(self, sock):
        self.sock = sock
        self.file = sock.makefile("rb")

    @classmethod
    def connect(cls, port, path, wrap=lambda s: s, host="127.0.0.1"):
        sock = wrap(socket.create_connection(("127.0.0.1", port), 5))
        sock.settimeout(8)
        peer = cls(sock)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                     f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n".encode())
        peer.status = peer.head()[0].split(" ")[1]
        return peer

    def head(self):
        lines = []
        while (line := self.file.readline()) not in (b"\r\n", b""):
            lines.append(line.decode("latin-1").strip())
        return lines or ["- 000 closed"]

    def send(self, opcode, data, **k):
        self.sock.sendall(frame(opcode, data if isinstance(data, bytes) else data.encode(), **k))

    def receive(self):
        """(opcode, data), or None once the connection has ended."""
        try:
            head = self.file.read(2)
            if len(head) < 2:
                return None
            n = head[1] & 127
            if n >= 126:
                n = int.from_bytes(self.file.read(2 if n == 126 else 8), "big")
            key = self.file.read(4) if head[1] & 128 else None
            data = self.file.read(n)
            return head[0] & 15, mask(data, key) if key else data
        except OSError:
            return None

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.file.close()
        self.sock.close()


HELLO = {"type": "e2ee_hello", "v": 2, "clientPublicKeyB64": base64.b64encode(bytes(32)).decode(),
         "clientNonceB64": base64.b64encode(bytes(32)).decode(), "capabilities": {"framing": [2], "payloadKinds": ["text", "binary"]},
         "context": {"protocol": "orca-mobile-e2ee", "initiator": "mobile", "responder": "desktop", "transport": "direct"}}


def sealed(opcode, length=300, version=2, direction=0, kind=None):
    """Looks like an encrypted v2 message from the phone: 12 bytes, version, direction, kind, 0, the rest random."""
    data = os.urandom(12) + bytes([version, direction, opcode - 1 if kind is None else kind, 0]) + os.urandom(length - 16)
    return base64.b64encode(data) if opcode == 1 else data


class FakeOrca:
    """Stands in for Orca on the computer: accepts WebSockets, answers the hello, echoes everything after it."""

    def __init__(self, port=0):
        self.server = socket.create_server(("127.0.0.1", port))
        self.port = self.server.getsockname()[1]
        self.requests, self.hellos = [], []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                sock, _ = self.server.accept()
            except OSError:
                return  # closed by the test
            threading.Thread(target=self.talk, args=(sock,), daemon=True).start()

    def talk(self, sock):
        peer = Peer(sock)
        self.requests.append(peer.head())
        if not self.requests[-1][0].startswith("GET"):
            return peer.close()
        sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        first = True
        try:
            while (message := peer.receive()) and message[0] != 8:
                if first:
                    self.hellos.append(message[1])
                    first = False
                    peer.send(1, json.dumps({"type": "e2ee_ready", "v": 2}), masked=False)
                else:
                    peer.send(message[0], message[1], masked=False)
        except OSError:
            pass
        peer.close()
