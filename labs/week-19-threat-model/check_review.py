"""Compare the findings of your review with those of an experienced reviewer.

    python check_review.py booking/design.md booking/findings.csv

It knows only fingerprints of the statements. Your reasons are for a human.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare the findings of a design review.")
    parser.add_argument("design", type=Path)
    parser.add_argument("findings", type=Path)
    options = parser.parse_args()
    try:
        numbers = re.findall(r"^\*\*(D\d+)\*\*", options.design.read_text(encoding="utf-8"), re.M)
        path = options.design.with_name("review.json")
        known = json.loads(path.read_text(encoding="utf-8"))
        with options.findings.open(encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        if not numbers:
            raise ValueError("the design has no statements")
        found, extra, thin = set(), [], []
        for row in rows:
            number = row["statement"].strip()
            if number not in numbers:
                raise ValueError(f"the design has no statement {number!r}")
            text = f"week-19|{options.design.parent.name}|{number}"
            mark = hashlib.sha256(text.encode()).hexdigest()[:16]
            if mark in known:
                found.add(number)
            else:
                extra.append(number)
            if min(len(row["harm"] or ""), len(row["proposal"] or "")) < 25:
                thin.append(number)
    except (OSError, ValueError, KeyError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{len(found)} of {len(known)} faults found.")
    if extra:
        print(f"The other reviewer did not report: {', '.join(extra)}. Can you defend them?")
    if thin:
        print(f"Harm or proposal is too short: {', '.join(thin)}")
    ready = len(found) == len(known) and not thin and len(extra) <= 2
    print("The review is ready." if ready else "The review is not ready.")
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
