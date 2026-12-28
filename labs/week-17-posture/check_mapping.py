"""Check your mapping of controls to frameworks.

    python check_mapping.py mapping.csv

It accepts one good reference per field. Auditors may choose others for good
reasons, so read its answer as a second opinion.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ACCEPTED = {
    "storage-not-public": ("S3.8", "A.8.3", "PR.AA-05", "7.2"),
    "admins-use-mfa": ("IAM.5", "A.8.5", "PR.AA-03", "8.4"),
    "audit-trail": ("CloudTrail.1 CloudTrail.4", "A.8.15", "PR.PS-04", "10.2"),
    "databases-encrypted": ("RDS.3", "A.8.24", "PR.DS-01", "3.5"),
    "keys-are-new": ("IAM.3", "A.5.17", "PR.AA-01", "8.6"),
}
FIELDS = ("security_hub", "iso_27001_2022", "nist_csf_2_0", "pci_dss_4_0_1")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with Path(sys.argv[1]).open(encoding="utf-8", newline="") as file:
            rows = {row["control"]: row for row in csv.DictReader(file)}
        correct = 0
        for control, answers in ACCEPTED.items():
            wrong = [
                field
                for field, answer in zip(FIELDS, answers, strict=True)
                if (rows[control][field] or "").strip() not in answer.split()
            ]
            correct += len(FIELDS) - len(wrong)
            print(
                f"{'LOOK' if wrong else 'ok  '} {control}{': ' if wrong else ''}{', '.join(wrong)}"
            )
    except (OSError, KeyError, csv.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    total = len(ACCEPTED) * len(FIELDS)
    print(f"{correct} of {total} are correct.")
    return 0 if correct == total else 1


if __name__ == "__main__":
    sys.exit(main())
