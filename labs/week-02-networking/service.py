"""Local services for week 2, some of them broken on purpose.

    python service.py lab
    python service.py assignment

They listen on 127.0.0.1 only. Stop them with Ctrl+C.

For the assignment, diagnose the services from outside. Reading this file to
find the faults defeats the purpose.
"""

from __future__ import annotations

import ssl
import sys
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import certs

Reply = tuple[int, dict[str, str], str]

HOME: Reply = (200, {}, "Harbourline\n")
LAB: dict[str, Reply] = {
    "/": HOME,
    "/old": (301, {"Location": "/"}, ""),
    "/account": (401, {"WWW-Authenticate": 'Basic realm="staff"'}, "Sign in first\n"),
    "/private": (403, {}, "You are signed in but not allowed\n"),
    "/error": (500, {}, "Something failed\n"),
    "/login": (200, {"Set-Cookie": "session=abc123; Path=/"}, "Welcome\n"),
}


def fixed(reply: Reply) -> Callable[[str], Reply]:
    return lambda _path: reply


def lab(path: str) -> Reply:
    return LAB.get(path, (404, {}, "Not found\n"))


def loop(path: str) -> Reply:
    return 302, {"Location": "/b" if path == "/a" else "/a"}, ""


# Port, what it answers, and the certificate it uses for TLS.
SCENARIOS: dict[str, list[tuple[int, Callable[[str], Reply], str | None]]] = {
    "lab": [
        (8080, lab, None),
        (8443, fixed(HOME), "good"),
        (8444, fixed(HOME), "expired"),
        (8445, fixed(HOME), "wrong-name"),
    ],
    "assignment": [
        (9001, fixed((503, {"X-Upstream": "127.0.0.1:9099"}, "Upstream connect failed\n")), None),
        (9002, fixed(HOME), "expired"),
        (9003, fixed(HOME), "wrong-name"),
        (9004, loop, None),
        (9055, fixed((200, {}, "Reports service, listening on 9055\n")), None),
        (
            9006,
            fixed((401, {"WWW-Authenticate": 'Basic realm="staff"'}, "Staff sign-in\n")),
            None,
        ),
    ],
}


def _handler(answer: Callable[[str], Reply]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "Harbourline"
        sys_version = ""

        def do_GET(self) -> None:
            code, headers, text = answer(self.path)
            body = text.encode()
            self.send_response(code)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            """Stay quiet, so that learners see only their own commands."""

    return Handler


class Server(ThreadingHTTPServer):
    def handle_error(self, *_: object) -> None:
        """A client that rejects a certificate is expected here."""


def start(scenario: str) -> list[Server]:
    certs.create()
    servers = []
    for port, answer, certificate in SCENARIOS[scenario]:
        server = Server(("127.0.0.1", port), _handler(answer))
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(f"certs/{certificate}.pem", f"certs/{certificate}.key")
            # The handshake then happens in the request thread, not the accept loop.
            server.socket = context.wrap_socket(
                server.socket, server_side=True, do_handshake_on_connect=False
            )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    return servers


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in SCENARIOS:
        print("usage: python service.py lab|assignment", file=sys.stderr)
        return 2
    try:
        start(sys.argv[1])
    except OSError as error:
        print(f"error: {error}. Another program may be using the port.", file=sys.stderr)
        return 1
    print("Services are running. Press Ctrl+C to stop.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
