"""Create the practice files for week 1. Everything is synthetic.

python3 make_lab.py          # creates ./practice
python3 make_lab.py --force  # replaces ./practice
"""

from __future__ import annotations

import argparse
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

START = datetime(2026, 11, 30, 1, 0, tzinfo=UTC)
ATTACKER = "203.0.113.50"
GUESSES = ("admin", "root", "test", "deploy", "backup")
MARKER = ".academy-lab"


def auth_log() -> list[str]:
    events: list[tuple[int, str]] = []
    for minute in range(0, 180, 12):  # Normal staff activity
        events.append(
            (minute * 60, "Accepted publickey for maya from 198.51.100.7 port 50111 ssh2")
        )
    for second in (640, 2110, 4205):  # Somebody mistyping a password
        events.append((second, "Failed password for maya from 198.51.100.7 port 50112 ssh2"))
    for attempt in range(140):  # The attack
        user = GUESSES[attempt % len(GUESSES)]
        known = "" if user in {"root", "deploy"} else "invalid user "
        text = f"Failed password for {known}{user} from {ATTACKER} port {40000 + attempt} ssh2"
        events.append((3600 + attempt * 9, text))
    events.append((4871, f"Accepted password for deploy from {ATTACKER} port 40999 ssh2"))
    lines = [
        (second, f"sshd[{800 + index}]: {text}") for index, (second, text) in enumerate(events)
    ]
    for second, command in (
        (4902, "/usr/bin/id"),
        (4935, "/usr/bin/cat /srv/app/etc/app.conf"),
        (5010, "/usr/bin/tee -a /home/deploy/.ssh/authorized_keys"),
    ):
        lines.append((second, f"sudo: deploy : USER=root ; COMMAND={command}"))
    return [
        f"{(START + timedelta(seconds=s)).strftime('%Y-%m-%dT%H:%M:%SZ')} web-01 {text}"
        for s, text in sorted(lines)
    ]


def create(target: Path) -> None:
    contents = {
        "logs/auth.log": ("\n".join(auth_log()) + "\n", 0o640),
        "logs/app.log": ("INFO booking service started\nWARN slow response 2100ms\n" * 20, 0o640),
        "etc/app.conf": ("[database]\nhost = db.internal\npassword = Not-A-Real-Password\n", 0o644),
        "keys/deploy.key": ("This stands in for a private key.\n", 0o644),
        "keys/README.txt": ("Keys must be readable by their owner only.\n", 0o644),
        "scripts/backup.sh": ("#!/usr/bin/env bash\ntar -czf backup.tgz /srv/app\n", 0o777),
        "scripts/report.sh": ("#!/usr/bin/env bash\ndf -h\n", 0o755),
        "notes/handover to new team.txt": ("The old password is in app.conf.\n", 0o644),
        MARKER: ("Created by make_lab.py\n", 0o644),
    }
    for name, (text, mode) in contents.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)


def main() -> int:
    parser = argparse.ArgumentParser(description="Create the week 1 practice files.")
    parser.add_argument("--force", action="store_true", help="replace an existing practice folder")
    force = parser.parse_args().force
    target = Path("practice")
    if target.exists():
        # Only ever delete a folder that this script created.
        if not force or not (target / MARKER).exists():
            print("error: ./practice exists. Use --force to replace a lab folder.", file=sys.stderr)
            return 2
        shutil.rmtree(target)
    create(target)
    print("Created ./practice")
    return 0


if __name__ == "__main__":
    sys.exit(main())
