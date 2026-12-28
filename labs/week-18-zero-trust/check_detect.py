"""Compare the alarms of your rules with what really happened.

    python check_detect.py detect.py signins

The answers are stored as fingerprints, so you cannot read them here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from check_access import HERE, load


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare alarms with what really happened.")
    parser.add_argument("program", type=Path)
    parser.add_argument("folder", type=Path)
    options = parser.parse_args()
    try:
        name = options.folder.resolve().relative_to(HERE).as_posix()
        known = set(json.loads((options.folder / "expected.json").read_text(encoding="utf-8")))
        alarms = sorted(load(options.program).alarms(options.folder))
    except Exception as error:  # The rules are the learner's own program.
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    found = 0
    for rule, user in alarms:
        text = f"week-18|{name}|{rule}|{user}"
        right = hashlib.sha256(text.encode()).hexdigest()[:16] in known
        found += right
        print(f"{'attack     ' if right else 'FALSE ALARM'} {rule}: {user}")
    print(f"{found} of {len(known)} attacks found, {len(alarms) - found} false alarm(s).")
    return 0 if found == len(known) == len(alarms) else 1


if __name__ == "__main__":
    sys.exit(main())
