"""Start a site and check that it is safe, and that it still works.

    python check_site.py shop

It starts server.py from the folder on a free port of this computer, and sends
the requests in checks.json.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from typing import Any


def free_port() -> int:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        return server.getsockname()[1]


def ask(port: int, path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], str]:
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        found = {name.lower(): value for name, value in response.getheaders()}
        return response.status, found, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def problem(check: dict[str, Any], port: int) -> str:
    status, headers, text = ask(port, check["path"], check.get("send", {}))
    if status not in check.get("status", [200]):
        return f"the status is {status}"
    for wanted in check.get("contains", []):
        if wanted not in text:
            return f"{wanted!r} is missing"
    for unwanted in check.get("lacks", []):
        if unwanted in text:
            return f"the answer contains {unwanted!r}"
    for name, wanted in check.get("headers", {}).items():
        if wanted.lower() not in headers.get(name.lower(), "").lower():
            return f"the header {name} should contain {wanted!r}"
    for name, unwanted in check.get("headers_lack", {}).items():
        if unwanted.lower() in headers.get(name.lower(), "").lower():
            return f"the header {name} contains {unwanted!r}"
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a site.")
    parser.add_argument("folder", type=Path)
    options = parser.parse_args()
    try:
        checks = json.loads((options.folder / "checks.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    port = free_port()
    server = subprocess.Popen(
        [sys.executable, "server.py"], cwd=options.folder,
        env={**os.environ, "HOST": "127.0.0.1", "PORT": str(port)},
    )  # fmt: skip
    try:
        for _ in range(50):
            if server.poll() is not None:
                print("error: server.py stopped", file=sys.stderr)
                return 2
            try:
                ask(port, "/", {})
                break
            except OSError:
                time.sleep(0.1)
        passed = 0
        for check in checks:
            try:
                why = problem(check, port)
            except (OSError, HTTPException) as error:
                why = f"no answer: {error}"
            passed += not why
            print(f"{'FAIL' if why else 'ok  '} {check['name']}{f': {why}' if why else ''}")
    finally:
        server.terminate()
        server.wait(timeout=10)
    print(f"{passed} of {len(checks)} checks pass.")
    return 0 if checks and passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
