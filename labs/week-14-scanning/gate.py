"""Decide whether a release may go on.

    semgrep scan --metrics off --config rules --json app > code.json
    python gate.py app --code code.json --today 2026-12-28

The gate compares the packages in requirements.txt with a saved list of known
vulnerabilities (advisories.json), reads the findings of Semgrep, and looks for
your decision on each one in triage.json. Everything without a valid decision
stops the release.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([0-9]+(?:\.[0-9]+)*)$")
MAX_DAYS = 90
# Reasons for "not affected" from the VEX documents, in the words of OpenVEX.
REASONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


class GateError(Exception):
    """An input is missing or broken. The gate must not guess."""


def number(version: str) -> tuple[int, ...]:
    parts = [int(part) for part in version.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def is_fixed(version: str, fixed_in: list[str]) -> bool:
    """A repair may exist in several lines, such as 1.26.19 and 2.2.2."""
    mine, fixes = number(version), sorted(map(number, fixed_in))
    return mine >= fixes[-1] or any(fix[0] == mine[0] and mine >= fix for fix in fixes)


def packages(path: Path) -> dict[str, str]:
    found = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        match = PIN.match(line)
        if not match:
            raise GateError(f"requirements.txt: use an exact version, not {line!r}")
        found[match[1].lower()] = match[2]
    return found


def findings(app: Path, code: Path) -> Iterator[dict[str, Any]]:
    advisories = json.loads((HERE / "advisories.json").read_text(encoding="utf-8"))
    installed = packages(app / "requirements.txt")
    covered = {item["package"] for item in advisories["advisories"]}
    for name in sorted(set(installed) - covered):
        raise GateError(f"the saved list says nothing about {name}, so it is not assessed")
    for item in advisories["advisories"]:
        version = installed.get(item["package"])
        if version and not is_fixed(version, item["fixed_in"]):
            yield {**item, "where": f"{item['package']} {version}"}
    report = json.loads(code.read_text(encoding="utf-8"))
    if report.get("errors"):
        raise GateError("Semgrep reported errors, so the code was not scanned completely")
    if not report["paths"]["scanned"]:
        raise GateError("Semgrep scanned no files")
    for item in report["results"]:
        rule = item["check_id"].rsplit(".", 1)[-1]
        place = f"{Path(item['path']).name}:{item['start']['line']}"
        yield {
            "id": f"{rule}@{place}", "where": place, "summary": item["extra"]["message"],
            "known_exploited": False,
        }  # fmt: skip


def problem(finding: dict[str, Any], decision: dict[str, Any] | None, today: date) -> str:
    """Say why this finding stops the release, or return an empty string."""
    if decision is None:
        return "no decision"
    if len(decision.get("reason", "")) < 30:
        return "explain the decision in 'reason'"
    status = decision.get("status")
    if status == "not_affected":
        if decision.get("justification") not in REASONS:
            return "'justification' must be one of the VEX reasons"
        return "" if decision.get("evidence") else "name the 'evidence', such as a file and line"
    if status == "accepted":
        if finding["known_exploited"]:
            return "attackers use this now, so it cannot be accepted"
        if not decision.get("owner"):
            return "an accepted risk needs an 'owner'"
        try:
            left = (date.fromisoformat(decision["expires"]) - today).days
        except (KeyError, ValueError):
            return "an accepted risk needs a date in 'expires'"
        if left < 0:
            return f"the acceptance ended on {decision['expires']}"
        return f"at most {MAX_DAYS} days are allowed" if left > MAX_DAYS else ""
    return "'status' must be not_affected or accepted. Repair the rest."


def main() -> int:
    parser = argparse.ArgumentParser(description="Decide whether a release may go on.")
    parser.add_argument("app", type=Path)
    parser.add_argument("--code", type=Path, required=True, help="the JSON report of Semgrep")
    parser.add_argument("--today", type=date.fromisoformat, default=date.today())
    parser.add_argument("--all", action="store_true", help="show every finding that stops")
    parser.add_argument("--draft", metavar="PACKAGE", help="print an empty decision, and stop")
    options = parser.parse_args()
    try:
        found = list(findings(options.app, options.code))
        text = (options.app / "triage.json").read_text(encoding="utf-8")
        decisions: dict[str, Any] = {}
        for decision in json.loads(text):
            for name in decision["ids"]:
                if name in decisions:
                    raise GateError(f"triage.json has two decisions for {name}")
                decisions[name] = decision
    except (OSError, ValueError, KeyError, TypeError, AttributeError, GateError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    stops = [(f, why) for f in found if (why := problem(f, decisions.get(f["id"]), options.today))]
    if options.draft:
        names = [f["id"] for f, _ in stops if f.get("package") == options.draft]
        print(json.dumps([{"ids": names, "status": "", "reason": ""}], indent=2))
        return 0
    print(f"{len(found)} finding(s):")
    for where, count in Counter(f["where"].split(":")[0] for f in found).items():
        print(f"  {count:3} {where}")
    # First what is used by attackers, and then what is most likely to be used soon.
    stops.sort(key=lambda s: (not s[0]["known_exploited"], -(s[0].get("epss") or 0), s[0]["id"]))
    for finding, why in stops if options.all else stops[:10]:
        epss = f" EPSS {finding['epss']:.4f}" if "epss" in finding else ""
        note = " KNOWN EXPLOITED" if finding["known_exploited"] else ""
        print(f"STOP {finding['id']} ({finding['where']}){epss}{note}: {why}")
    if len(stops) > 10 and not options.all:
        print(f"... and {len(stops) - 10} more. Use --all to see them.")
    for name in sorted(set(decisions) - {f["id"] for f in found}):
        print(f"note: {name} is not in the findings any more. Remove the decision.")
    print("The release is stopped." if stops else "The release may go on.")
    return 1 if stops else 0


if __name__ == "__main__":
    sys.exit(main())
