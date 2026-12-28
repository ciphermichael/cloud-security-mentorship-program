"""Check who is responsible for what, in three service models.

    python check_matrix.py matrix.csv

The answers follow Microsoft's shared responsibility matrix, which describes
the general model that AWS and Google Cloud also use.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

MODELS = ("iaas", "paas", "saas")
ANSWERS = {
    "customer data": ("customer", "customer", "customer"),
    "identities and users": ("customer", "customer", "customer"),
    "client devices": ("customer", "customer", "shared"),
    "applications": ("customer", "shared", "shared"),
    "network controls": ("customer", "shared", "provider"),
    "operating system": ("customer", "provider", "provider"),
    "physical hosts": ("provider", "provider", "provider"),
}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python check_matrix.py matrix.csv", file=sys.stderr)
        return 2
    try:
        with Path(sys.argv[1]).open(encoding="utf-8", newline="") as file:
            rows = {row["area"]: row for row in csv.DictReader(file)}
        given = {
            (area, model): (rows[area][model] or "").strip().lower()
            for area in ANSWERS
            for model in MODELS
        }
    except (OSError, KeyError, UnicodeDecodeError) as error:
        print(f"error: cannot read the matrix: {error!r}", file=sys.stderr)
        return 2
    wrong = [
        (area, model)
        for area, answers in ANSWERS.items()
        for model, answer in zip(MODELS, answers, strict=True)
        if given[area, model] != answer
    ]
    for area, model in wrong:
        print(f"- {area}, {model}: '{given[area, model]}' is not right")
    print(f"{len(given) - len(wrong)} of {len(given)} are correct.")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
