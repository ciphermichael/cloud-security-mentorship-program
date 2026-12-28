"""Read IAM policy documents.

This inspects one policy at a time. It does not calculate effective access,
because it does not combine policies, denies, boundaries, SCPs or RCPs.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

# Actions that let a principal raise its own access when the resource is broad.
ESCALATION_ACTIONS = (
    "iam:AddUserToGroup",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:CreatePolicyVersion",
    "iam:PassRole",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy",
    "iam:UpdateLoginProfile",
)

_BROAD_IAM_ARN = re.compile(r"^arn:[^:]*:iam::[^:]*:(\*|(user|group|role|policy)/\*)$")


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def allow_statements(document: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """IAM accepts either one statement or a list of them."""
    for statement in as_list(document.get("Statement")):
        if statement.get("Effect") == "Allow":
            yield statement


def matches(pattern: str, value: str) -> bool:
    """Match an IAM action pattern. Only ``*`` and ``?`` are wildcards."""
    parts = (".*" if char == "*" else "." if char == "?" else re.escape(char) for char in pattern)
    return re.fullmatch("".join(parts), value, re.IGNORECASE) is not None


def allows_action(statement: dict[str, Any], action: str) -> bool:
    if "NotAction" in statement:
        return not any(matches(p, action) for p in as_list(statement["NotAction"]))
    return any(matches(p, action) for p in as_list(statement.get("Action")))


def _all_resources(statement: dict[str, Any]) -> bool:
    return "NotResource" in statement or "*" in as_list(statement.get("Resource"))


def is_admin(statement: dict[str, Any]) -> bool:
    """True for every action on every resource, including through NotAction."""
    if not _all_resources(statement):
        return False
    if "NotAction" in statement:
        return True
    return any(set(p) <= {"*", ":"} for p in as_list(statement.get("Action")))


def escalation_actions(statement: dict[str, Any]) -> list[str]:
    """Escalation actions this statement allows on a broad set of resources."""
    broad = _all_resources(statement) or any(
        _BROAD_IAM_ARN.match(r) for r in as_list(statement.get("Resource"))
    )
    if not broad:
        return []
    return [a for a in ESCALATION_ACTIONS if allows_action(statement, a)]


def condition_values(statement: dict[str, Any], key: str) -> list[str]:
    """Values an equality or pattern test requires for a condition key.

    ``IfExists`` and ``ForAllValues`` are ignored on purpose: both can be true
    when the key is missing, so they do not enforce anything on their own.
    """
    accepted = {"stringequals", "stringlike", "stringequalsignorecase"}
    values: list[str] = []
    for operator, tests in (statement.get("Condition") or {}).items():
        name = operator.lower().removeprefix("foranyvalue:")
        if name not in accepted:
            continue
        for test_key, expected in tests.items():
            if test_key.lower() == key.lower():
                values.extend(str(item) for item in as_list(expected))
    return values
