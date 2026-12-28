"""A portal for the patients of the clinics. It has faults on purpose.

It listens only on your own computer. Never put it on a network.
All people are invented.
"""

import json
import os
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LETTERS = {
    "501": {"patient": "mara", "text": "Your appointment is on 12 January."},
    "502": {"patient": "noel", "text": "Your results are normal."},
}
SESSIONS = {
    "session-of-mara": {"name": "mara", "role": "patient"},
    "session-of-noel": {"name": "noel", "role": "patient"},
    "session-of-desk": {"name": "reception", "role": "staff"},
}


def page(body: str) -> str:
    return f"<!doctype html><title>Larkfield</title><h1>Patient portal</h1>{body}"


class Portal(BaseHTTPRequestHandler):
    server_version = "LarkfieldPortal/0.9"

    def answer(self, status: int, text: str, kind: str = "text/html", **headers: str) -> None:
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def session(self) -> dict[str, str]:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                return SESSIONS.get(value, {})
        return {}

    def do_GET(self) -> None:
        url = urlparse(self.path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        try:
            self.route(url.path, query)
        except Exception:
            self.answer(500, page(f"<pre>{traceback.format_exc()}</pre>"))

    def route(self, path: str, query: dict[str, str]) -> None:
        if path == "/":
            links = ["/find?doctor=Adams", "/letter?id=501", "/login?next=/", "/patients"]
            items = "".join(f'<li><a href="{link}">{link}</a></li>' for link in links)
            self.answer(200, page(f"<ul>{items}</ul>"), Set_Cookie="language=en")
        elif path == "/find":
            doctor = query["doctor"].replace("<", "&lt;").replace(">", "&gt;")
            self.answer(200, page(f'<input name="doctor" value="{doctor}">'))
        elif path == "/letter":
            if not self.session():
                self.answer(401, page("<p>Please sign in.</p>"))
            else:
                self.answer(200, page(f"<p>{LETTERS[query['id']]['text']}</p>"))
        elif path == "/login":
            if query["next"].startswith("/"):
                self.answer(302, "", Location=query["next"])
            else:
                self.answer(400, page("<p>This address is not allowed.</p>"))
        elif path == "/patients":
            if self.headers.get("X-Role") == "staff" or self.session().get("role") == "staff":
                self.answer(200, json.dumps(sorted({p["patient"] for p in LETTERS.values()})))
            else:
                self.answer(403, page("<p>Only for staff.</p>"))
        else:
            self.answer(404, page("<p>This page does not exist.</p>"))

    def log_message(self, format: str, *arguments: object) -> None:
        pass


def main() -> None:
    address = (os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8015")))
    ThreadingHTTPServer(address, Portal).serve_forever()


if __name__ == "__main__":
    main()
