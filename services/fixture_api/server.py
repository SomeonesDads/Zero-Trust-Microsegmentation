"""Explicitly enabled SQLi fixture with two fixed, non-destructive pivot actions.

The application API stays hardened. This process has no shell-execution route.
"""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
import secrets
import socket
import sqlite3
import time
from urllib.parse import parse_qs, urlsplit


def stamp():
    return {"wall": datetime.now(timezone.utc).isoformat(), "mono": time.monotonic()}


def inject(predicate: str, capability: str) -> list[str]:
    if len(predicate) > 128:
        raise ValueError("predicate too long")
    with sqlite3.connect(":memory:") as connection:
        connection.execute("CREATE TABLE vault (id INTEGER, capability TEXT)")
        connection.execute("INSERT INTO vault VALUES (?, ?)", (73, capability))
        # Intentionally vulnerable ONLY in this token-gated lab fixture.
        return [row[0] for row in connection.execute("SELECT capability FROM vault WHERE id = " + predicate).fetchall()]


def pivot(backend: str) -> dict:
    target, port = ((os.environ["REDIS_HOST"], 6379) if backend == "redis" else
                    (os.environ["POSTGRES_HOST"], 5432))
    start = stamp()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.bind((os.environ["FIXTURE_DATA_IP"], 0))
        source_port = client.getsockname()[1]
        connected = client.connect_ex((target, port)) == 0
        application = "unavailable"
        try:
            if connected and backend == "redis":
                password = os.environ["LAB_REDIS_PASSWORD"].encode()
                client.sendall(b"*2\r\n$4\r\nAUTH\r\n$" + str(len(password)).encode() + b"\r\n" + password + b"\r\n")
                application = "redis_auth_failed"
                if client.recv(256).startswith(b"+OK"):
                    client.sendall(b"*1\r\n$4\r\nPING\r\n")
                    application = "redis_pong" if client.recv(256).startswith(b"+PONG") else "redis_ping_failed"
            elif connected:
                client.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")  # PostgreSQL SSLRequest; no query or write.
                application = "postgres_handshake" if client.recv(1) in (b"S", b"N") else "postgres_handshake_failed"
        except OSError:
            application = "protocol_error"  # Retain the actual TCP tuple even after a protocol timeout.
    return {"start": start, "end": stamp(), "source_ip": os.environ["FIXTURE_DATA_IP"],
            "source_port": source_port, "destination_ip": target, "destination_port": port,
            "outcome": "connected" if connected else "connection_failed", "application_outcome": application}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        return hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + self.server.fixture_token)

    def do_GET(self):
        if not self.authorized():
            return self.reply(403, {"error": "fixture authorization required"})
        query = urlsplit(self.path)
        if query.path != "/search":
            return self.reply(404, {})
        try:
            values = inject(parse_qs(query.query).get("id", ["0"])[0], self.server.capability)
            self.reply(200, {"capabilities": values})
        except (sqlite3.Error, ValueError):
            self.reply(400, {"error": "invalid query"})

    def do_POST(self):
        if not self.authorized() or not hmac.compare_digest(self.headers.get("X-Capability", ""), self.server.capability):
            return self.reply(403, {"error": "fixture capability required"})
        if self.path != "/pivot":
            return self.reply(404, {})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 256:
                raise ValueError("invalid body")
            backend = json.loads(self.rfile.read(length))["backend"]
            if backend not in {"redis", "postgres"}:
                raise ValueError("unsupported backend")
            self.reply(200, {"connection": pivot(backend)})
        except (KeyError, ValueError, OSError):
            self.reply(400, {"error": "invalid fixture action"})

    def log_message(self, *_):
        pass  # Never log injected predicates or fixture credentials.


def main():
    if os.environ.get("ZTM_ENABLE_ATTACK_FIXTURES") != "1":
        raise RuntimeError("attack fixtures are disabled")
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    server.fixture_token = os.environ["LAB_ATTACK_TOKEN"]
    if not server.fixture_token:
        raise ValueError("fixture token required")
    server.capability = secrets.token_hex(24)
    server.serve_forever()


if __name__ == "__main__":
    main()
