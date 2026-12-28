"""Compare access to an S3 bucket with a list of expected decisions.

    python access.py storage

This teaching model covers bucket policies, Block Public Access, KMS key
policies and simple identity permissions. It leaves out ACLs, SCPs, permissions
boundaries, grants, access points and most conditions, and it stops with an
error when it meets something it does not understand.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ACCOUNT = "111122223333"
KEYS_NEEDED = {"s3:GetObject": "kms:Decrypt", "s3:PutObject": "kms:GenerateDataKey"}
FIXED_CONDITIONS = {"aws:SourceVpce", "aws:PrincipalOrgID", "aws:SourceAccount"}
SETTINGS = {"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"}
STATEMENT_KEYS = {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}

Statement = dict[str, Any]


class PolicyError(ValueError):
    """A file uses something this model does not support."""


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def matches(pattern: str, value: str) -> bool:
    parts = (".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch("".join(parts), value) is not None


def account_of(who: str) -> str | None:
    return None if who == "anonymous" else who.split(":")[4]


def principals(statement: Statement) -> list[str]:
    value = statement["Principal"]
    if value == "*":
        return ["*"]
    if not isinstance(value, dict) or set(value) != {"AWS"}:
        raise PolicyError("this model supports only '*' and AWS principals")
    return as_list(value["AWS"])


def conditions_met(statement: Statement, request: dict[str, Any]) -> bool:
    context = {"aws:SecureTransport": str(request.get("tls", True)).lower()}
    context |= {key: value for key, value in request.items() if key.startswith("aws:")}
    for operator, tests in statement.get("Condition", {}).items():
        for key, wanted in tests.items():
            values = [str(v).lower() if operator == "Bool" else v for v in as_list(wanted)]
            if operator in {"Bool", "StringEquals"}:
                met = context.get(key) in values
            elif operator == "StringNotEquals":
                met = context.get(key) not in values
            else:
                raise PolicyError(f"unsupported condition operator '{operator}'")
            if not met:
                return False
    return True


def applies(statement: Statement, request: dict[str, Any], action: str, resource: str) -> bool:
    if set(statement) - STATEMENT_KEYS:
        raise PolicyError(f"unsupported statement keys: {sorted(set(statement) - STATEMENT_KEYS)}")
    return (
        any(matches(p, action) for p in as_list(statement["Action"]))
        and any(matches(p, resource) for p in as_list(statement["Resource"]))
        and conditions_met(statement, request)
    )


def is_public(policy: dict[str, Any]) -> bool:
    """AWS treats a policy as public unless each grant is tied to fixed values."""
    return any(
        s["Effect"] == "Allow"
        and "*" in principals(s)
        and not any(
            key in FIXED_CONDITIONS and not any("*" in str(v) for v in as_list(value))
            for key, value in s.get("Condition", {}).get("StringEquals", {}).items()
        )
        for s in policy["Statement"]
    )


def effect(policy: dict[str, Any], request: dict[str, Any], action: str, resource: str) -> str:
    """What a resource policy says: deny, direct, account (delegated) or silent."""
    who = request["who"]
    own_account = f"arn:aws:iam::{account_of(who)}:root"
    found = "silent"
    for statement in policy["Statement"]:
        if not applies(statement, request, action, resource):
            continue
        named = principals(statement)
        if "*" in named or who in named:
            if statement["Effect"] == "Deny":
                return "deny"
            found = "direct"
        elif own_account in named and who != "anonymous":
            if statement["Effect"] == "Deny":
                return "deny"
            found = "account" if found == "silent" else found
    return found


class Bucket:
    def __init__(self, folder: Path) -> None:
        def read(name: str) -> Any:
            return json.loads((folder / name).read_text(encoding="utf-8"))

        self.policy = read("bucket-policy.json")
        self.key_policy = read("key-policy.json")
        self.block = read("public-access-block.json")
        self.identities = read("identities.json")
        if set(self.block) != SETTINGS or not all(isinstance(v, bool) for v in self.block.values()):
            raise PolicyError("public-access-block.json needs its four settings, true or false")

    def _identity_allows(self, who: str, action: str) -> bool:
        return any(matches(p, action) for p in self.identities.get(who, []))

    def decide(self, request: dict[str, Any]) -> tuple[str, str]:
        who, action, resource = request["who"], request["action"], request["resource"]
        own = account_of(who) == ACCOUNT
        identity = self._identity_allows(who, action)
        says = effect(self.policy, request, action, resource)
        if says == "deny":
            return "deny", "explicit deny in the bucket policy"
        if not own and self.block["RestrictPublicBuckets"] and is_public(self.policy):
            return "deny", "Block Public Access"
        granted = says == "direct" or identity if own else says != "silent" and identity
        if who == "anonymous":
            granted = says == "direct"
        if not granted:
            return "deny", "no permission for the bucket"

        key_action = KEYS_NEEDED.get(action)
        if key_action:
            key_says = effect(self.key_policy, request, key_action, "*")
            key_identity = self._identity_allows(who, key_action)
            allowed = key_says == "direct" if own else key_says != "silent" and key_identity
            if own and key_says == "account":
                allowed = key_identity
            if key_says == "deny" or not allowed or who == "anonymous":
                return "deny", "no permission for the key"
        return "allow", "bucket and key allow it" if key_action else "bucket allows it"


def main() -> int:
    parser = argparse.ArgumentParser(description="Check access to a bucket.")
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder
    try:
        bucket = Bucket(folder)
        requests = json.loads((folder / "requests.json").read_text(encoding="utf-8"))
        results = [(request, *bucket.decide(request)) for request in requests]
    except KeyError as error:
        print(f"error: a field is missing: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError, IndexError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    correct = 0
    for request, decision, reason in results:
        good = decision == request["expected"]
        correct += good
        print(f"{'ok   ' if good else 'WRONG'} {request['id']:<3} {request['what']}")
        print(f"          {decision}: {reason}")
    print(f"{correct} of {len(results)} decisions are correct.")
    return 0 if correct == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
