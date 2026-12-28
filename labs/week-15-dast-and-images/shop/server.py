"""The small shop of the ferry company. It has faults on purpose.

It listens only on your own computer. Never put it on a network.
"""

import json
import os
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BOOKINGS = {
    "1": {"owner": "ann", "text": "Two adults, 14 May"},
    "2": {"owner": "bo", "text": "One car, 2 June"},
}
SESSIONS = {"session-of-ann": "ann", "session-of-bo": "bo"}  # Invented, for the lab.


def page(body: str) -> str:
    return f"<!doctype html><title>Ferry shop</title><h1>Ferry shop</h1>{body}"


class Shop(BaseHTTPRequestHandler):
    server_version = "FerryShop/1.2"

    def answer(self, status: int, text: str, kind: str = "text/html", **headers: str) -> None:
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def user(self) -> str | None:
        """Who is signed in? The browser sends the cookie `session`."""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                return SESSIONS.get(value)
        return None

    def do_GET(self) -> None:
        url = urlparse(self.path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        try:
            self.route(url.path, query)
        except Exception:
            self.answer(500, page(f"<pre>{traceback.format_exc()}</pre>"))

    def route(self, path: str, query: dict[str, str]) -> None:
        if path == "/":
            links = ["/search?q=Skye", "/booking?id=1", "/api/echo?text=hello", "/leave?to=/"]
            items = "".join(f'<li><a href="{link}">{link}</a></li>' for link in links)
            self.answer(200, page(f"<ul>{items}</ul>"), Set_Cookie="visitor=1")
        elif path == "/search":
            self.answer(200, page(f"<p>No ferry found for {query['q']}</p>"))
        elif path == "/booking":
            self.answer(200, page(f"<p>{BOOKINGS[query['id']]['text']}</p>"))
        elif path == "/api/echo":
            self.answer(200, json.dumps({"text": query["text"]}), "application/json")
        elif path == "/leave":
            self.answer(302, "", Location=query["to"])
        elif path == "/health":
            self.answer(200, "ok", "text/plain")
        elif path == "/debug":
            self.answer(200, json.dumps(dict(os.environ)), "application/json")
        else:
            self.answer(404, page("<p>This page does not exist.</p>"))

    def log_message(self, format: str, *arguments: object) -> None:
        pass


def main() -> None:
    address = (os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8015")))
    ThreadingHTTPServer(address, Shop).serve_forever()


if __name__ == "__main__":
    main()
