"""Check the times of your timeline.

    python check_timeline.py timeline.py my-case
    python check_timeline.py timeline.py assignment/case

The true times are stored as fingerprints, so you cannot read them here.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent


def answers_for(folder: Path) -> tuple[str, Path]:
    """The assignment has its own answers. Every other case belongs to the lab."""
    inside = folder.resolve().is_relative_to(HERE / "assignment")
    return ("case", HERE / "assignment/answers.json") if inside else ("live", HERE / "answers.json")


def mark(*parts: object) -> str:
    return hashlib.sha256("|".join(["week-20", *map(str, parts)]).encode()).hexdigest()[:16]


def true_time(case: str, ref: str, time: datetime, known: set[str]) -> bool:
    if time.tzinfo is None:
        raise ValueError(f"{ref} has a time without a zone")
    return mark(case, ref, f"{time.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}") in known


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the times of a timeline.")
    parser.add_argument("program", type=Path)
    parser.add_argument("case", type=Path)
    options = parser.parse_args()
    try:
        case, answers = answers_for(options.case)
        known = set(json.loads(answers.read_text(encoding="utf-8"))["timeline"])
        spec = importlib.util.spec_from_file_location("learner", options.program)
        if spec is None or spec.loader is None:
            raise ValueError(f"{options.program} is not a Python file")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        rows = module.rows(options.case)
        sources: dict[str, list[bool]] = {}
        for time, ref, _ in rows:
            source = "trail" if ref[0] == "t" else ref.split(":")[0].rstrip("0123456789")
            sources.setdefault(source, []).append(true_time(case, ref, time, known))
    except Exception as error:  # The timeline is the learner's own program.
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    names = {"s": "siem", "r": "runtime", "m": "metrics"}
    for source, results in sorted(sources.items()):
        verdict = "ok  " if all(results) else "LOOK"
        print(f"{verdict} {names.get(source, source)}: {sum(results)} of {len(results)} times")
    good = sum(sum(results) for results in sources.values())
    ordered = [row[0] for row in rows] == sorted(row[0] for row in rows)
    print(f"{'ok  ' if ordered else 'LOOK'} the order")
    print(f"{good} of {len(known)} records have their true time.")
    return 0 if ordered and good == len(known) == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
