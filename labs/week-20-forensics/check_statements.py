"""Check how sure you are, and which records you name.

    python check_statements.py statements.csv
    python check_statements.py assignment/statements.csv

    confirmed   at least two sources that do not depend on each other show it
    likely      one source shows it, and nothing speaks against it
    open        the evidence is missing, or it does not answer the question
    wrong       the evidence speaks against it

It cannot judge your reasons. It only counts whether you wrote one.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

from check_timeline import answers_for, mark

STATUS = ("confirmed", "likely", "open", "wrong")


def look(case: str, row: dict[str, str], known: dict[str, dict[str, Any]]) -> list[str]:
    name, status = row["id"], row["status"].strip()
    if status not in STATUS:
        return [f"the status is one of: {', '.join(STATUS)}"]
    if mark(case, name, status) != known[name]["status"]:
        return ["think about the status again"]
    problems = []
    records = row["records"].split()
    accepted = known[name]["records"]
    if strange := [ref for ref in records if mark(case, name, ref) not in accepted]:
        problems.append(f"does not show this directly: {', '.join(strange)}")
    kinds = {ref.split(":")[0].rstrip("0123456789") if ref[0] != "t" else "t" for ref in records}
    needed = {"confirmed": 2, "likely": 1, "wrong": 1, "open": 0}[status]
    if len(kinds) < needed:
        problems.append(f"name records from {needed} source(s)")
    if len(row["why"].strip()) < 25:
        problems.append("'why' needs a full sentence")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="Check statements about a case.")
    parser.add_argument("file", type=Path)
    options = parser.parse_args()
    good = 0
    try:
        case, answers = answers_for(options.file)
        known = json.loads(answers.read_text(encoding="utf-8"))["statements"]
        with options.file.open(encoding="utf-8", newline="") as file:
            rows = {row["id"]: row for row in csv.DictReader(file)}
        if set(rows) != set(known):
            raise ValueError(f"the file must hold {', '.join(known)}")
        for name in known:
            problems = look(case, rows[name], known)
            good += not problems
            note = f": {'; '.join(problems)}" if problems else ""
            print(f"{'LOOK' if problems else 'ok  '} {name}{note}")
    except KeyError as error:
        print(f"error: the column {error} is missing", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{good} of {len(known)} statements are ready.")
    return 0 if good == len(known) else 1


if __name__ == "__main__":
    sys.exit(main())
