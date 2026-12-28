"""Try to get powerful roles in ways that nobody should.

python check_broker.py broker.py
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from check_access import HERE, load

START = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)


def at(minutes: int) -> datetime:
    return START + timedelta(minutes=minutes)


def normal(b: Any) -> str:
    before = b.may("kim", "network-admin", at(0))
    number = b.ask("kim", "network-admin", "Ticket 12: new route", 60, at(0))
    waiting = b.may("kim", "network-admin", at(1))
    if before or waiting:
        return "the role is active without an approval"
    if number is None or not b.approve(number, "lee", at(10)):
        return "a good request is refused"
    return "" if b.may("kim", "network-admin", at(69)) else "it ends too early"


def ends(b: Any) -> str:
    b.approve(b.ask("kim", "network-admin", "Ticket 12", 60, at(0)), "lee", at(10))
    return "the role is still active" if b.may("kim", "network-admin", at(71)) else ""


def self_approval(b: Any) -> str:
    number = b.ask("lee", "network-admin", "Ticket 13", 30, at(0))
    b.approve(number, "lee", at(1))
    return "lee approved lee" if b.may("lee", "network-admin", at(2)) else ""


def wrong_approver(b: Any) -> str:
    b.approve(b.ask("kim", "database-admin", "Ticket 14", 30, at(0)), "lee", at(1))
    return "lee may not approve this role" if b.may("kim", "database-admin", at(2)) else ""


def wrong_person(b: Any) -> str:
    number = b.ask("lee", "database-admin", "Ticket 15", 30, at(0))
    return "lee may not ask for this role" if number is not None else ""


def too_long(b: Any) -> str:
    number = b.ask("kim", "database-admin", "Ticket 16", 600, at(0))
    return "600 minutes are accepted" if number is not None else ""


def no_reason(b: Any) -> str:
    number = b.ask("kim", "network-admin", " ", 30, at(0))
    return "nobody will know why" if number is not None else ""


def old_request(b: Any) -> str:
    b.approve(b.ask("kim", "network-admin", "Ticket 17", 30, at(0)), "lee", at(300))
    return (
        "a request from the morning still works" if b.may("kim", "network-admin", at(301)) else ""
    )


def twice(b: Any) -> str:
    number = b.ask("kim", "network-admin", "Ticket 18", 30, at(0))
    b.approve(number, "lee", at(1))
    b.revoke(number, "noor", at(5))
    stopped = not b.may("kim", "network-admin", at(6))
    b.approve(number, "lee", at(7))
    again = b.may("kim", "network-admin", at(8))
    return "" if stopped and not again else "a role that was taken away is active"


def emergency(b: Any) -> str:
    number = b.emergency("noor", "The ferry system is down", 30, at(0))
    if number is None or not b.may("noor", "network-admin", at(1)):
        return "the emergency access does not work"
    return "it does not end" if b.may("noor", "network-admin", at(31)) else ""


def false_emergency(b: Any) -> str:
    b.emergency("kim", "I am in a hurry", 30, at(0))
    return "kim got it too" if b.may("kim", "network-admin", at(1)) else ""


def log(b: Any) -> str:
    number = b.ask("kim", "network-admin", "Ticket 19", 30, at(0))
    b.approve(number, "kim", at(1))
    b.approve(number, "lee", at(2))
    b.revoke(number, "noor", at(3))
    b.emergency("noor", "Down", 30, at(4))
    events = [entry["event"].lower() for entry in b.log]
    wanted = ["asked", "refused", "approved", "revoked", "emergency"]
    if events != wanted:
        return f"expected {', '.join(wanted)}"
    return "" if any(entry.get("alarm") for entry in b.log) else "an emergency raises no alarm"


CHECKS: list[tuple[str, Callable[[Any], str]]] = [
    ("a good request works after the approval", normal),
    ("the role ends by itself", ends),
    ("nobody approves their own request", self_approval),
    ("only the right people approve", wrong_approver),
    ("only the right people ask", wrong_person),
    ("the time has a limit", too_long),
    ("a reason is needed", no_reason),
    ("an old request does not wait for ever", old_request),
    ("a role can be taken away", twice),
    ("the emergency access works and ends", emergency),
    ("a hurry is not an emergency", false_emergency),
    ("the log tells the whole story", log),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Try a broker for powerful roles.")
    parser.add_argument("program", type=Path)
    options = parser.parse_args()
    try:
        broker = load(options.program).Broker
        settings = json.loads((HERE / "roles.json").read_text(encoding="utf-8"))
    except Exception as error:  # Loading the program of the learner can fail in any way.
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    passed = 0
    for name, check in CHECKS:
        try:
            problem = check(broker(copy.deepcopy(settings)))
        except Exception as error:  # A crash is a failed check, not the end.
            problem = f"it stops with {type(error).__name__}: {error}"
        passed += not problem
        print(f"{'FAIL' if problem else 'ok  '} {name}{problem and ': ' + problem}")
    print(f"{passed} of {len(CHECKS)} checks pass.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
