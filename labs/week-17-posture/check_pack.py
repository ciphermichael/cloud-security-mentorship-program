"""Check an evidence pack before an auditor does.

    python check_pack.py my-pack/pack.json

It compares the files with their checksums, and your results with fingerprints.
The answers themselves are not in this program. It cannot judge your sentences.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

FOLDER = Path(__file__).resolve().parent / "assignment"
CONTROLS = ("leavers", "access-review", "restore", "encryption", "log-retention")
# The files that somebody needs to repeat the result.
NEEDED = {
    "leavers": {"staff.csv", "accounts.csv"},
    "access-review": {"inventory.json", "access-reviews.csv"},
    "restore": {"inventory.json", "backups.csv"},
    "encryption": {"inventory.json", "databases.json"},
    "log-retention": {"inventory.json", "log-settings.json"},
}


def fingerprint(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(["week-17", *parts]).encode()).hexdigest()[:16]


def check_control(control: dict[str, Any], known: dict[str, str]) -> list[str]:
    name, problems = control["id"], []
    listed = {item["file"]: item["sha256"] for item in control["evidence"]}
    for file, checksum in listed.items():
        path = FOLDER / "evidence" / Path(file).name
        if hashlib.sha256(path.read_bytes()).hexdigest() != checksum:
            problems.append(f"the checksum of {file} is wrong")
    if missing := NEEDED[name] - set(listed):
        problems.append(f"nobody can repeat this without {', '.join(sorted(missing))}")
    for field in ("status", "population", "failed", "gaps"):
        value = sorted(control[field]) if isinstance(control[field], list) else control[field]
        if fingerprint(name, field, value) != known[f"{name}/{field}"]:
            problems.append(f"look at '{field}' again")
    for field in ("statement", "limits"):
        if len(control[field]) < 40:
            problems.append(f"'{field}' needs a full sentence")
    if control["status"] != "pass":
        if not control["owner"] or len(control["next_step"]) < 20:
            problems.append("name an 'owner' and a 'next_step'")
        elif date.fromisoformat(control["due"]) <= date(2026, 12, 28):
            problems.append("'due' must be in the future")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="Check an evidence pack.")
    parser.add_argument("pack", type=Path)
    options = parser.parse_args()
    results: list[tuple[str, list[str]]] = []
    try:
        pack = json.loads(options.pack.read_text(encoding="utf-8"))
        known = json.loads((FOLDER / "fingerprints.json").read_text(encoding="utf-8"))
        controls = {control["id"]: control for control in pack["controls"]}
        decisions = {item["id"]: item for item in pack["exceptions"]}
        for name in CONTROLS:
            found = check_control(controls[name], known) if name in controls else ["it is missing"]
            results.append((name, found))
        for name in ("E1", "E2", "E3"):
            item = decisions.get(name, {"decision": "", "why": ""})
            wrong = fingerprint(name, item["decision"]) != known[name]
            found = ["look at the decision again"] if wrong else []
            results.append((name, found + (["say why"] if len(item["why"]) < 30 else [])))
        summary = fingerprint("summary", pack["score"], pack["coverage"]) == known["summary"]
        results.append(("score and coverage", [] if summary else ["count again"]))
    except KeyError as error:
        print(f"error: {error} is missing in the pack", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for name, problems in results:
        note = f": {'; '.join(problems)}" if problems else ""
        print(f"{'LOOK' if problems else 'ok  '} {name}{note}")
    good = sum(not problems for _, problems in results)
    print(f"{good} of {len(results)} parts are ready.")
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
