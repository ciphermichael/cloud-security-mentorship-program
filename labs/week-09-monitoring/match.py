"""Test Amazon EventBridge rules with sample events.

    python match.py .            # the lab: rules/ and tests.json
    python match.py assignment

A rule file holds an event pattern, as EventBridge uses it. This tool supports
exact values, prefix, suffix, anything-but, exists, equals-ignore-case, wildcard,
numeric, cidr and $or. It refuses other operators. It does not check whether AWS
would deliver the event: that depends on your trail, the region and the rule's state.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

MISSING = object()


class PatternError(ValueError):
    """EventBridge would refuse this pattern, or this tool does not support it."""


def same(left: Any, right: Any) -> bool:
    numbers = not isinstance(left, bool) and not isinstance(right, bool)
    if numbers and isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def numeric(test: Any, value: Any) -> bool:
    if not isinstance(test, list) or not test or len(test) % 2:
        raise PatternError('numeric needs pairs, such as ["<", 1024]')
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    results = []
    for operator, number in zip(test[::2], test[1::2], strict=True):
        if operator not in ("<", "<=", ">", ">=", "=") or not isinstance(number, (int, float)):
            raise PatternError(f"numeric cannot use {operator!r} {number!r}")
        results.append(
            {
                "<": value < number,
                "<=": value <= number,
                ">": value > number,
                ">=": value >= number,
                "=": value == number,
            }[operator]
        )
    return all(results)


def in_network(network: str, value: Any) -> bool:
    try:
        return ipaddress.ip_address(value) in ipaddress.ip_network(network)
    except ValueError:
        return False  # CloudTrail also puts service names in address fields.


def text_test(operator: str, wanted: Any, value: Any) -> bool:
    if not isinstance(wanted, str):
        raise PatternError(f"{operator} needs text")
    if not isinstance(value, str):
        return False
    if operator == "prefix":
        return value.startswith(wanted)
    if operator == "suffix":
        return value.endswith(wanted)
    if operator == "equals-ignore-case":
        return value.lower() == wanted.lower()
    if operator == "wildcard":
        expression = ".*".join(re.escape(part) for part in wanted.split("*"))
        return re.fullmatch(expression, value, re.DOTALL) is not None
    return in_network(wanted, value)


def leaf(choice: Any, value: Any) -> bool:
    """Compare one choice from a pattern with one value from the event."""
    if isinstance(choice, list):
        raise PatternError("a list inside a list is not allowed")
    if not isinstance(choice, dict):
        return value is not MISSING and same(choice, value)
    if len(choice) != 1:
        raise PatternError("an operator must be alone in its brackets")
    operator, wanted = next(iter(choice.items()))
    if operator == "exists":
        if not isinstance(wanted, bool):
            raise PatternError("exists needs true or false")
        return (value is not MISSING) is wanted
    if operator == "anything-but":
        choices = wanted if isinstance(wanted, list) else [wanted]
        if not choices:
            raise PatternError("anything-but needs at least one value")
        results = [leaf(item, value) for item in choices]
        return value is not MISSING and not any(results)
    if operator == "numeric":
        return numeric(wanted, value)
    if operator in ("prefix", "suffix", "equals-ignore-case", "wildcard", "cidr"):
        return text_test(operator, wanted, value)
    raise PatternError(f"the operator {operator!r} is not supported")


def matches(pattern: Any, event: Any) -> bool:
    """Every field in the pattern must match. A list in the event matches if one item does."""
    if not isinstance(pattern, dict) or not pattern:
        raise PatternError("a pattern is an object with at least one field")
    if isinstance(event, list):
        # Test an empty object too, so that mistakes in the pattern are always found.
        return any([matches(pattern, item) for item in event]) and matches(pattern, {}) is not None
    results = []
    for field, wanted in pattern.items():
        if field == "$or":
            if not isinstance(wanted, list) or len(wanted) < 2:
                raise PatternError("$or needs a list of at least two patterns")
            results.append(any([matches(item, event) for item in wanted]))
            continue
        value = event.get(field, MISSING) if isinstance(event, dict) else MISSING
        if isinstance(wanted, dict):
            results.append(matches(wanted, {} if value is MISSING else value))
        elif isinstance(wanted, list) and wanted:
            values = value if isinstance(value, list) else [value]
            values = values or [MISSING]  # EventBridge treats an empty list as missing
            results.append(any([leaf(choice, item) for choice in wanted for item in values]))
        else:
            raise PatternError(f"the value of {field!r} must be in square brackets")
    return all(results)


def main() -> int:
    parser = argparse.ArgumentParser(description="Test EventBridge patterns with sample events.")
    parser.add_argument("folder", type=Path, help="holds rules/ and tests.json")
    folder = parser.parse_args().folder
    name = ""
    try:
        tests = json.loads((folder / "tests.json").read_text(encoding="utf-8"))
        rules = {}
        for path in sorted((folder / "rules").glob("*.json")):
            name = path.name
            rules[path.stem] = json.loads(path.read_text(encoding="utf-8"))
            matches(rules[path.stem], {})
        name = "tests.json"
        right = 0
        for test in tests:
            alert = matches(rules[test["rule"]], test["event"])
            right += alert == test["alert"]
            result = "ok  " if alert == test["alert"] else "FAIL"
            print(f"{result} {test['id']} {test['rule']}: {'alert' if alert else 'quiet'}")
            if alert != test["alert"]:
                print(f"       expected {'alert' if test['alert'] else 'quiet'}: {test['why']}")
    except KeyError as error:
        print(f"error: {name}: missing rule or field {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as error:
        print(f"error: {name}: {error}", file=sys.stderr)
        return 2
    print(f"{right} of {len(tests)} decisions are correct.")
    return 0 if tests and right == len(tests) else 1


if __name__ == "__main__":
    sys.exit(main())
