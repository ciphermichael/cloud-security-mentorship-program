"""Check a container image. This needs Docker.

docker build -t ferry-shop:1.0 shop
python check_image.py shop ferry-shop:1.0
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from http.client import HTTPConnection, HTTPException
from pathlib import Path

SECRET = re.compile(r"\b(?!GPG_KEY)\w*(?:KEY|SECRET|PASSWORD|TOKEN)\w*=\S")
FIXED_BASE = re.compile(r"^FROM\s+(?:--\S+\s+)?\S+@sha256:[0-9a-f]{64}(?:\s|$)", re.I)
# No write access, no special rights, and no way to get new ones.
LOCKED = ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges")


def docker(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["docker", *arguments],  # noqa: S607
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip


def output(*arguments: str) -> str:
    result = docker(*arguments)
    if result.returncode:
        raise RuntimeError(result.stderr.strip().splitlines()[-1])
    return result.stdout


def fixed_base(folder: Path, image: str) -> str:
    lines = (folder / "Dockerfile").read_text(encoding="utf-8").splitlines()
    bases = [line for line in lines if line.upper().startswith("FROM ")]
    loose = [line for line in bases if not FIXED_BASE.match(line)]
    return f"no digest in: {loose[0]}" if loose or not bases else ""


def not_root(folder: Path, image: str) -> str:
    user = json.loads(output("inspect", image))[0]["Config"].get("User") or "root"
    return f"it runs as {user}" if user.split(":")[0] in ("root", "0") else ""


def no_secrets(folder: Path, image: str) -> str:
    text = output("history", "--no-trunc", "--format", "{{.CreatedBy}}", image)
    text += "\n".join(json.loads(output("inspect", image))[0]["Config"].get("Env") or [])
    found = SECRET.search(text)
    return f"the image holds {found[0].split('=')[0]}" if found else ""


def only_needed_files(folder: Path, image: str) -> str:
    name = f"week15-files-{uuid.uuid4().hex[:8]}"
    output("create", "--name", name, image)
    try:
        extra = [
            path.name
            for path in sorted(folder.iterdir())
            if path.name != "server.py"
            and docker("cp", f"{name}:/app/{path.name}", "-").returncode == 0
        ]
    finally:
        docker("rm", "--force", name)
    return f"the image holds {', '.join(extra)}" if extra else ""


def no_shell(folder: Path, image: str) -> str:
    result = docker("run", "--rm", "--network=none", "--entrypoint", "/bin/sh", image, "-c", "true")
    return "" if result.returncode else "an attacker finds a shell"


def works_locked(folder: Path, image: str) -> str:
    name = f"week15-run-{uuid.uuid4().hex[:8]}"
    output("run", "--detach", "--name", name, "--publish=127.0.0.1::8015", *LOCKED, image)
    try:
        port = int(output("port", name, "8015").split(":")[-1])
        for _ in range(40):
            try:
                connection = HTTPConnection("127.0.0.1", port, timeout=3)
                connection.request("GET", "/health")
                connection.getresponse().read()
                return ""
            except (OSError, HTTPException):
                time.sleep(0.25)
        return "no answer after ten seconds"
    finally:
        docker("rm", "--force", name)


CHECKS: list[tuple[str, Callable[[Path, str], str]]] = [
    ("the base image is fixed by its digest", fixed_base),
    ("it does not run as root", not_root),
    ("no secret in the image", no_secrets),
    ("only the files that it needs", only_needed_files),
    ("no shell", no_shell),
    ("it works without write access and rights", works_locked),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a container image.")
    parser.add_argument("folder", type=Path, help="the folder with the Dockerfile")
    parser.add_argument("image")
    options = parser.parse_args()
    passed = 0
    try:
        output("inspect", options.image)
        for name, check in CHECKS:
            problem = check(options.folder, options.image)
            passed += not problem
            print(f"{'FAIL' if problem else 'ok  '} {name}{f': {problem}' if problem else ''}")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{passed} of {len(CHECKS)} checks pass.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
