"""Run threat hunts, and check that each conclusion fits the evidence.

    python hunt.py .               # all hunts in hunts/
    python hunt.py . --show H1     # also print the rows that a hunt returns
    python hunt.py assignment

A hunt is a .json file with a KQL query beside it. For every source that a hunt
names, the tool counts the days with at least one event. An empty day is a gap:
the hunt could not have seen anything on that day.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from academy_common.kql import KqlError, execute, load, parse_time, show

RESULTS = ("found", "nothing_found", "not_assessed")
FIELDS = ("id", "question", "technique", "from", "to", "sources", "query", "result", "notes")


class HuntError(ValueError):
    """The hunt cannot be run as it is written."""


def check_technique(technique: str) -> None:
    attack = json.loads(Path(__file__).with_name("attack.json").read_text(encoding="utf-8"))
    if technique in attack["retired"]:
        raise HuntError(f"{technique} is retired. Use {attack['retired'][technique]}.")
    if technique not in attack["techniques"]:
        raise HuntError(f"technique {technique!r} is not in attack.json")


def coverage(source: dict[str, str], tables: dict[str, Any], days: list[Any]) -> tuple[str, int]:
    """Describe one source, and count the days on which it has no events."""
    table, test = source["table"], source.get("where", "")
    if table not in tables:
        raise HuntError(f"there is no table named {table!r}")
    query = f"{table} | where {test}" if test else table
    _, rows = execute(query, tables, days[-1])
    seen = {row["TimeGenerated"].date() for row in rows}
    empty = [day for day in days if day.date() not in seen]
    text = f"{table}{f' ({test})' if test else ''}: {len(days) - len(empty)} of {len(days)} days"
    if empty:
        text += ", nothing on " + ", ".join(day.strftime("%d %b") for day in empty)
    return text, len(empty)


def run_hunt(path: Path, tables: dict[str, Any]) -> tuple[dict[str, Any], Any, list[str], str]:
    """Return the hunt, the rows, a line for each source, and the result the evidence allows."""
    hunt = json.loads(path.read_text(encoding="utf-8"))
    for field in FIELDS:
        if field not in hunt:
            raise HuntError(f"the field {field!r} is missing")
    check_technique(hunt["technique"])
    if not hunt["sources"]:
        raise HuntError("name the sources that could answer the question")
    query = path.with_name(hunt["query"]).read_text(encoding="utf-8")
    start, end = parse_time(hunt["from"]), parse_time(hunt["to"]) + timedelta(days=1)
    if not timedelta(0) < end - start <= timedelta(days=366):
        raise HuntError("'to' must not be before 'from'")
    window = {
        name: (columns, [row for row in rows if start <= row["TimeGenerated"] < end])
        for name, (columns, rows) in tables.items()
    }
    named = {source["table"] for source in hunt["sources"]}
    code = re.sub(r"//[^\n]*", "", query)
    for table in tables:
        if re.search(rf"\b{table}\b", code) and table not in named:
            raise HuntError(f"the query uses {table}, but the hunt does not name it as a source")
    days = [start + timedelta(days=n) for n in range((end - start).days)]
    checks = [coverage(source, window, days) for source in hunt["sources"]]
    result = execute(query, window, end)
    if result[1]:
        allowed = "found"
    else:
        allowed = "not_assessed" if any(gaps for _, gaps in checks) else "nothing_found"
    return hunt, result, [text for text, _ in checks], allowed


def judge(hunt: dict[str, Any], allowed: str) -> str:
    """Return the problem with a conclusion, or an empty string."""
    if hunt["result"] not in RESULTS:
        return f"write the result: {', '.join(RESULTS)}"
    if hunt["result"] != allowed:
        reasons = {
            "found": "the query returns rows. Report them, or improve the query.",
            "not_assessed": "there are gaps, so nobody can say that nothing happened",
            "nothing_found": "the sources are complete, and the query returns nothing",
        }
        return f"the result is {hunt['result']!r}, but {reasons[allowed]}"
    if len(hunt["notes"].split()) < 8:
        return "explain the result in 'notes', in a sentence or two"
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run threat hunts and check the conclusions.")
    parser.add_argument("folder", type=Path, help="holds hunts/ and data/")
    parser.add_argument("--show", metavar="ID", help="also print the rows of this hunt")
    options = parser.parse_args()
    complete = 0
    try:
        tables = load(options.folder / "data")
        paths = sorted((options.folder / "hunts").glob("*.json"))
        if not paths:
            raise HuntError("there are no hunts")
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for path in paths:
        try:
            hunt, result, sources, allowed = run_hunt(path, tables)
            problem = judge(hunt, allowed)
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
            reason = error.strerror if isinstance(error, OSError) else error
            if isinstance(error, KqlError):
                reason = f"query: {error}"
            print(f"FAIL {path.stem}: {reason}")
            continue
        complete += not problem
        print(f"{'FAIL' if problem else 'ok  '} {path.stem}: {problem or hunt['result']}")
        print(f"       {len(result[1])} row(s) for: {hunt['question']}")
        for line in sources:
            print(f"       {line}")
        if options.show == hunt["id"]:
            print(show(result))
    print(f"{complete} of {len(paths)} hunts are complete.")
    return 0 if complete == len(paths) else 1


if __name__ == "__main__":
    sys.exit(main())
