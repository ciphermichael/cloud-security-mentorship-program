"""A very small scanner for web applications on your own computer.

    python probe.py http://127.0.0.1:8015

It follows the links on the first page, sends a harmless mark, and looks at the
answers. It refuses every address that is not this computer.
"""

from __future__ import annotations

import argparse
import sys
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException, HTTPResponse
from urllib.parse import parse_qsl, urlencode, urlparse

LOCAL = {"127.0.0.1", "localhost", "::1"}
MARK = "<probe-15>"
HEADERS = ("Content-Security-Policy", "X-Content-Type-Options")


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]) -> None:
        self.found += [value for name, value in attributes if name == "href" and value]


class Target:
    def __init__(self, address: str) -> None:
        url = urlparse(address)
        if url.scheme != "http" or url.hostname not in LOCAL:
            raise ValueError("only http addresses on this computer are allowed")
        self.host, self.port = url.hostname, url.port or 80

    def get(self, path: str) -> tuple[HTTPResponse, str]:
        # http.client does not follow redirects, so we never leave this computer.
        connection = HTTPConnection(self.host, self.port, timeout=5)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            return response, response.read().decode("utf-8", "replace")
        finally:
            connection.close()


def scan(target: Target) -> tuple[list[str], set[str]]:
    findings: list[str] = []
    response, text = target.get("/")
    links = Links()
    links.feed(text)
    paths = [link for link in links.found if link.startswith("/")]
    for name in HEADERS:
        if not response.headers.get(name):
            findings.append(f"low     /  header {name} is missing")
    for cookie in response.headers.get_all("Set-Cookie", []):
        missing = [flag for flag in ("HttpOnly", "SameSite") if flag.lower() not in cookie.lower()]
        if missing:
            findings.append(f"low     /  cookie {cookie.split('=')[0]} lacks {', '.join(missing)}")
    for path in paths:
        url = urlparse(path)
        for name, _ in parse_qsl(url.query):
            values = dict(parse_qsl(url.query))
            place = f"{url.path}?{name}="
            response, text = target.get(f"{url.path}?{urlencode({**values, name: MARK})}")
            if MARK in text:
                findings.append(f"high    {place}  the mark comes back unchanged")
            if "Traceback" in text:
                findings.append(f"medium  {place}  an error shows how the program works")
            outside = "http://outside.example/"
            response, _ = target.get(f"{url.path}?{urlencode({**values, name: outside})}")
            if (response.headers.get("Location") or "").startswith(outside):
                findings.append(f"medium  {place}  sends the visitor to any address")
    order = ("high", "medium", "low")
    findings.sort(key=lambda text: (order.index(text.split()[0]), text))
    return findings, {"/", *(urlparse(path).path for path in paths)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a web application on this computer.")
    parser.add_argument("address")
    options = parser.parse_args()
    try:
        findings, pages = scan(Target(options.address))
    except (ValueError, OSError, HTTPException) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print("\n".join(findings))
    print(f"{len(findings)} finding(s) on {len(pages)} page(s): {', '.join(sorted(pages))}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
