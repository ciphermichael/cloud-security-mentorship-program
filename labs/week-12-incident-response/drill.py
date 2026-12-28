"""Run a playbook once in the pretend account, and print its audit log.

python drill.py server respond.py             # a dry run
python drill.py server respond.py --apply     # with the approval in server.json
python drill.py server respond.py --apply --fail 2 --rollback
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from check_playbook import Playbook, Suite
from kit import Audit, Cloud

HIDE = {"time", "incident", "requested_by", "approved_by", "action", "resource", "status"}


def show(result: object, audit: Audit) -> None:
    for entry in audit.entries:
        details = {key: value for key, value in entry.items() if key not in HIDE}
        text = f"{entry['status']:<8} {entry['action']}: {entry['resource']}"
        print(f"{text}  {json.dumps(details)}" if details else text)
    outcome = f"{type(result).__name__}: {result}" if isinstance(result, Exception) else result
    print(f"result: {outcome}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a playbook once.")
    parser.add_argument("suite", choices=["server", "identity"])
    parser.add_argument("playbook", type=Path)
    parser.add_argument("--apply", action="store_true", help="change the pretend account")
    parser.add_argument("--fail", type=int, metavar="N", help="make change number N fail")
    parser.add_argument("--rollback", action="store_true", help="then run the rollback")
    options = parser.parse_args()
    try:
        suite, book = Suite(options.suite), Playbook(options.playbook)
    except (OSError, ImportError, SyntaxError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    cloud = Cloud(suite.state, None if options.fail is None else options.fail - 1)
    show(*book.run("respond", cloud, suite.request, apply=options.apply))
    if options.rollback:
        cloud.fail_at = None
        print("-- rollback")
        show(*book.run("rollback", cloud, suite.request, apply=options.apply))
    print("-- the account now")
    print(json.dumps(cloud.state[suite.kind][suite.target], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
