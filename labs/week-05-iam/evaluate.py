"""Check IAM policies against a list of expected decisions.

    python evaluate.py booking-api

This is a teaching model of evaluation inside one AWS account. It covers
identity policies, permissions boundaries and SCPs. It does not cover resource
policies, session policies, RCPs or cross-account access, and it stops with an
error when it meets something it does not understand. AWS is the only authority
on a real decision.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

EXIT_OK, EXIT_MISMATCH, EXIT_ERROR = 0, 1, 2
STATEMENT_KEYS = {
    "Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition",
}  # fmt: skip


class PolicyError(ValueError):
    """The policy uses something this model does not support."""


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def wildcard(pattern: str, value: str, *, ignore_case: bool = False) -> bool:
    parts = (".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch("".join(parts), value, re.IGNORECASE if ignore_case else 0) is not None


def _in_scope(statement: dict[str, Any], key: str, value: str, *, ignore_case: bool) -> bool:
    """Match Action or Resource, including their Not forms."""
    negated = f"Not{key}"
    if (key in statement) == (negated in statement):
        raise PolicyError(f"a statement needs exactly one of {key} and {negated}")
    patterns = as_list(statement.get(key, statement.get(negated)))
    found = any(wildcard(p, value, ignore_case=ignore_case) for p in patterns)
    return found if key in statement else not found


def _condition_met(operator: str, expected: list[str], actual: str | None) -> bool:
    if_exists = operator.endswith("IfExists")
    name = operator.removesuffix("IfExists")
    tests = {
        "StringEquals": lambda want, got: want == got,
        "StringLike": wildcard,
        "Bool": lambda want, got: want.lower() == got.lower(),
    }
    negated = {"StringNotEquals": "StringEquals", "StringNotLike": "StringLike"}
    positive = negated.get(name, name)
    if positive not in tests:
        raise PolicyError(f"unsupported condition operator: {operator}")
    if actual is None:
        # AWS treats a missing key as "does not match", so negated tests succeed.
        return if_exists or name in negated
    matched = any(tests[positive](want, actual) for want in expected)
    return not matched if name in negated else matched


def applies(statement: dict[str, Any], request: dict[str, Any]) -> bool:
    unknown = set(statement) - STATEMENT_KEYS
    if unknown:
        raise PolicyError(f"unsupported statement element: {', '.join(sorted(unknown))}")
    if statement.get("Effect") not in {"Allow", "Deny"}:
        raise PolicyError("Effect must be Allow or Deny")
    context = {k.lower(): str(v) for k, v in request.get("context", {}).items()}
    return (
        _in_scope(statement, "Action", request["action"], ignore_case=True)
        and _in_scope(statement, "Resource", request["resource"], ignore_case=False)
        and all(
            _condition_met(operator, [str(v) for v in as_list(want)], context.get(key.lower()))
            for operator, tests in statement.get("Condition", {}).items()
            for key, want in tests.items()
        )
    )


def decide(policies: dict[str, dict[str, Any]], request: dict[str, Any]) -> tuple[str, str]:
    """Return the decision and the reason for it."""
    effects: dict[str, set[str]] = {}
    for name, document in policies.items():
        if document.get("Version") != "2012-10-17":
            raise PolicyError(f"{name}: Version must be 2012-10-17")
        statements = as_list(document["Statement"])
        effects[name] = {s["Effect"] for s in statements if applies(s, request)}

    for name, found in effects.items():
        if "Deny" in found:
            return "Deny", f"explicit deny in {name}"
    for name in ("scp", "identity", "boundary"):
        if name in effects and "Allow" not in effects[name]:
            return "Deny", f"no allow in {name}"
    return "Allow", "allowed by " + ", ".join(sorted(effects))


def load(folder: Path) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    policies = {
        name: json.loads((folder / f"{name}.json").read_text(encoding="utf-8"))
        for name in ("scp", "identity", "boundary")
        if (folder / f"{name}.json").exists()
    }
    if "identity" not in policies:
        raise PolicyError(f"{folder} has no identity.json")
    requests = json.loads((folder / "requests.json").read_text(encoding="utf-8"))
    return policies, requests


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check policies against expected decisions.")
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args(argv).folder
    try:
        policies, requests = load(folder)
        results = [(request, *decide(policies, request)) for request in requests]
    except (PolicyError, OSError, KeyError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR

    wrong = 0
    for request, decision, reason in results:
        good = decision == request["expected"]
        wrong += not good
        print(f"{'ok   ' if good else 'WRONG'} {request['id']} {decision:<5} {request['need']}")
        if not good:
            print(f"      expected {request['expected']}: {reason}")
    print(f"\n{len(results) - wrong} of {len(results)} decisions are correct.")
    return EXIT_MISMATCH if wrong else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
