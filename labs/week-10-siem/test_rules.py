"""Run KQL rules on a schedule against sample logs, and count the mistakes.

    python test_rules.py .            # the lab
    python test_rules.py assignment

Each rule has a .kql file and a .json file with its settings. The tool runs the
query at every interval, as Microsoft Sentinel does with a scheduled rule. A run
sees only events inside the lookback period that had arrived by then. This is a
model: Sentinel also waits five minutes before each run, and it can group alerts.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from academy_common.kql import INGESTED, KqlError, execute, load, parse_time, text_of

UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def period(text: str) -> timedelta:
    match = re.fullmatch(r"(\d+)([mhd])", str(text))
    if not match:
        raise KqlError(f"not a period: {text!r}. Write it as 5m, 1h or 14d.")
    value = timedelta(**{UNITS[match[2]]: int(match[1])})
    if not timedelta(minutes=5) <= value <= timedelta(days=14):
        raise KqlError(f"{text} is outside the range that Sentinel allows, 5m to 14d")
    return value


def run_schedule(rule: Path, tables: dict[str, Any], truth: dict[str, Any]) -> dict[str, list[Any]]:
    """Return the run times at which each entity raised an alert."""
    settings = json.loads(rule.with_suffix(".json").read_text(encoding="utf-8"))
    query = rule.read_text(encoding="utf-8")
    every, lookback = period(settings["every"]), period(settings["lookback"])
    if every > lookback:
        raise KqlError("'every' is longer than 'lookback', so events would be skipped")
    moment, end = parse_time(truth["from"]) + every, parse_time(truth["to"])
    alerts: dict[str, list[Any]] = {}
    while moment <= end:
        oldest = moment - lookback
        visible = {}
        for name, (names, records) in tables.items():
            window = [r for r in records if oldest < r["TimeGenerated"] <= moment]
            visible[name] = (names, [r for r in window if r[INGESTED] <= moment])
        columns, rows = execute(query, visible, moment)
        if settings["entity"] not in columns:
            raise KqlError(f"the result needs the column {settings['entity']!r}")
        for entity in dict.fromkeys(text_of(row[settings["entity"]]) for row in rows):
            alerts.setdefault(entity, []).append(moment)
        moment += every
    return alerts


def report(name: str, alerts: dict[str, list[Any]], truth: dict[str, Any]) -> bool:
    attacks, normal = truth["rules"][name]["attacks"], truth["rules"][name]["normal"]
    caught = [entity for entity in attacks if entity in alerts]
    false = [entity for entity in alerts if entity not in attacks]
    total = sum(map(len, alerts.values()))
    ready = len(caught) == len(attacks) and not false
    print(
        f"{'ok  ' if ready else 'FAIL'} {name}: caught {len(caught)} of {len(attacks)}, "
        f"{len(false)} false alarm(s), {total} alert(s)"
    )
    for entity, attack in attacks.items():
        if entity in caught:
            delay = alerts[entity][0] - parse_time(attack["at"])
            print(f"       caught {entity} after {int(delay.total_seconds() // 60)} min")
        else:
            print(f"       MISSED {entity}: {attack['why']}")
    for entity in false:
        print(f"       false alarm {ascii(entity)[1:-1]}: {normal.get(entity, 'normal activity')}")
    return ready


def main() -> int:
    parser = argparse.ArgumentParser(description="Test KQL rules on a schedule.")
    parser.add_argument("folder", type=Path, help="holds rules/, data/ and truth.json")
    parser.add_argument("--rule", help="test only this rule")
    options = parser.parse_args()
    name = "truth.json"
    try:
        truth = json.loads((options.folder / "truth.json").read_text(encoding="utf-8"))
        names = [options.rule] if options.rule else list(truth["rules"])
        name = "data"
        tables = load(options.folder / "data")
        ready = 0
        for name in names:
            rule = options.folder / "rules" / f"{name}.kql"
            ready += report(name, run_schedule(rule, tables, truth), truth)
    except KeyError as error:
        print(f"error: {name}: missing {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as error:
        print(f"error: {name}: {error}", file=sys.stderr)
        return 2
    print(f"{ready} of {len(names)} rules are ready.")
    return 0 if ready == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())
