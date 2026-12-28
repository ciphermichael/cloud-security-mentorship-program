"""Check coverage.csv: which log answers each question, and is it on by default?

    python check_coverage.py coverage.csv

It checks the usual case. "yes" means that a new account keeps the record without
any action from you, even if only for a limited time.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

SOURCES = {
    "cloudtrail-management": "CloudTrail management events",
    "cloudtrail-data": "CloudTrail data events",
    "flow-logs": "network flow logs",
    "dns-logs": "DNS query logs",
    "waf-logs": "web application firewall logs",
    "host-agent": "a security agent on the server",
    "activity-log": "Azure activity log",
    "resource-logs": "Azure resource logs",
    "sign-in-logs": "Entra ID sign-in logs",
    "admin-activity": "Google Cloud Admin Activity audit logs",
    "data-access": "Google Cloud Data Access audit logs",
    "database-audit": "the database's own audit log",
}
ANSWERS = {
    "C1": ("cloudtrail-management", "yes", "Event history keeps 90 days without a trail."),
    "C2": ("cloudtrail-data", "no", "Data events are never on by default."),
    "C3": ("flow-logs", "no", "They show addresses and ports, not content."),
    "C4": ("dns-logs", "no", "Resolver query logging must be configured for each VPC."),
    "C5": ("waf-logs", "no", "Without them you have only counts and samples."),
    "C6": ("host-agent", "no", "No cloud API sees inside your server."),
    "C7": ("activity-log", "yes", "Kept for 90 days. Export it to keep it longer."),
    "C8": ("resource-logs", "no", "Each resource needs a diagnostic setting."),
    "C9": ("sign-in-logs", "yes", "Kept for a short time that depends on your licence."),
    "C10": ("admin-activity", "yes", "It cannot be switched off, and is kept for 400 days."),
    "C11": ("data-access", "no", "Off for most services, because of the volume."),
    "C12": ("database-audit", "no", "To the cloud it is only a connection."),
}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with Path(sys.argv[1]).open(encoding="utf-8", newline="") as file:
            rows = {row["id"]: row for row in csv.DictReader(file)}
        right = 0
        for number, (source, default, reason) in ANSWERS.items():
            given = (rows[number]["source"] or "").strip().lower()
            on = (rows[number]["on_by_default"] or "").strip().lower()
            if given and given not in SOURCES:
                names = ", ".join(SOURCES)
                raise ValueError(f"{number}: unknown source {given!r}. Use one of: {names}")
            good = (given, on) == (source, default)
            right += good
            print(f"ok   {number}: {reason}" if good else f"FAIL {number}")
    except KeyError as error:
        print(f"error: missing row or column {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, csv.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{right} of {len(ANSWERS)} are correct.")
    return 0 if right == len(ANSWERS) else 1


if __name__ == "__main__":
    sys.exit(main())
