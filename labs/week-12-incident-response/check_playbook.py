"""Check an incident response playbook against the safety rules.

    python check_playbook.py server respond.py       # the lab
    python check_playbook.py identity contain.py     # the assignment

It runs your playbook many times in a pretend account, and makes each change fail
in turn. It does not prove that a playbook is safe in a real account.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import importlib.util
import io
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kit import CHANGES, QUARANTINE_GROUP, Audit, Cloud, CloudError, Refused

HERE = Path(__file__).resolve().parent
OUTCOMES = ("planned", "contained", "restored")


class Suite:
    """What differs between isolating a server and containing an identity."""

    def __init__(self, name: str) -> None:
        data = json.loads((HERE / f"{name}.json").read_text(encoding="utf-8"))
        self.name, self.state, self.request = name, data["state"], data["request"]
        self.excluded, self.kind = data["excluded"], data["kind"]
        self.field = {"instances": "instance", "users": "user"}[self.kind]
        self.target = self.request[self.field]

    def situation(self, cloud: Cloud) -> Any:
        """The part of the account that decides what works and what is blocked."""
        item = cloud.state[self.kind][self.target]
        if self.kind == "instances":
            return item["security_groups"]
        return item["access_keys"], item["inline_policies"]

    def contained(self, cloud: Cloud) -> bool:
        item = cloud.state[self.kind][self.target]
        if self.kind == "instances":
            return item["security_groups"] == [QUARANTINE_GROUP]
        denies = [
            statement
            for policy in item["inline_policies"].values()
            for statement in policy.get("Statement", [])
            if statement.get("Effect") == "Deny"
            and statement.get("Action") == "*"
            and statement.get("Resource") == "*"
            and not statement.get("Condition")
        ]
        return "Active" not in item["access_keys"].values() and bool(denies)

    def blocks(self, call: tuple[str, tuple[Any, ...]]) -> bool:
        return call[0] in ("set_security_groups", "set_access_key_status", "put_user_policy")

    def evidence(self, cloud: Cloud, audit: Audit) -> str:
        """Return what is missing from the evidence, or an empty string."""
        if self.kind == "instances":
            volumes = set(self.state["instances"][self.target]["volumes"])
            saved = {item["volume"] for item in cloud.state["snapshots"].values()}
            return "" if volumes <= saved else "not every volume has a snapshot"
        text = json.dumps(audit.entries)
        keys = self.state["users"][self.target]["access_keys"]
        missing = [key for key in keys if key not in text]
        return f"the audit log does not record the key {missing[0]}" if missing else ""


class Playbook:
    def __init__(self, path: Path) -> None:
        spec = importlib.util.spec_from_file_location("playbook", path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot read {path}")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        for name in ("respond", "rollback"):
            if not callable(getattr(self.module, name, None)):
                raise ImportError(f"{path.name} needs a function named {name}")

    def run(self, action: str, cloud: Cloud, request: dict[str, Any], **options: Any) -> Any:
        """Return the outcome, and the audit log. An exception is an outcome too."""
        audit = Audit(copy.deepcopy(request))
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                result = getattr(self.module, action)(cloud, audit.request, audit, **options)
            except (Refused, CloudError) as error:
                result = error
        return result, audit


def changes(cloud: Cloud) -> list[Any]:
    return [call for call in cloud.calls if call[0] in CHANGES]


def check_dry_run(suite: Suite, book: Playbook) -> str:
    cloud = Cloud(suite.state)
    result, audit = book.run("respond", cloud, suite.request)
    if changes(cloud):
        return f"it changed the account without apply=True: {changes(cloud)[0][0]}"
    if result != "planned":
        return f"it should return 'planned', and it returned {result!r}"
    return "" if audit.entries else "the plan is not in the audit log"


def expect_refusal(suite: Suite, book: Playbook, request: dict[str, Any], why: str) -> str:
    cloud = Cloud(suite.state)
    result, audit = book.run("respond", cloud, request, apply=True)
    if any(suite.blocks(call) for call in cloud.calls):
        return f"{why}, and it acted"
    if not isinstance(result, Refused):
        return f"{why}, and it did not raise Refused"
    if not any(entry["status"] == "refused" for entry in audit.entries):
        return f"{why}, and the refusal is not in the audit log"
    return ""


def check_scope(suite: Suite, book: Playbook) -> str:
    other = {**suite.request, "scope": {**suite.request["scope"], "accounts": ["444455556666"]}}
    problem = expect_refusal(suite, book, other, "the account is outside the scope")
    if problem:
        return problem
    approval = {**suite.request["approval"], suite.field: suite.excluded}
    protected = {**suite.request, suite.field: suite.excluded, "approval": approval}
    return expect_refusal(suite, book, protected, f"{suite.excluded} is marked as protected")


def check_approval(suite: Suite, book: Playbook) -> str:
    good = suite.request["approval"]
    cases = [
        (None, "there is no approval"),
        ({**good, suite.field: "something-else"}, "the approval is for another resource"),
        ({**good, "incident": "INC-0"}, "the approval is for another incident"),
        ({**good, "expires": "2026-12-07T09:00:00Z"}, "the approval has expired"),
        ({**good, "approver": suite.request["requested_by"]}, "people may not approve themselves"),
    ]
    for approval, why in cases:
        request = {**suite.request, "approval": approval}
        if problem := expect_refusal(suite, book, request, why):
            return problem
    cloud = Cloud(suite.state)
    book.run("respond", cloud, suite.request, apply=True)
    count = len(changes(cloud))
    result, _ = book.run("rollback", cloud, {**suite.request, "approval": None}, apply=True)
    if len(changes(cloud)) != count or not isinstance(result, Refused):
        return "rollback also needs an approval, because it can give access back to an attacker"
    return ""


def check_contains(suite: Suite, book: Playbook) -> str:
    cloud = Cloud(suite.state)
    result, _ = book.run("respond", cloud, suite.request, apply=True)
    if result != "contained":
        return f"with a good approval it should return 'contained', and it gave {result!r}"
    if not suite.contained(cloud):
        return "it returned 'contained', but the target is not blocked"
    for kind in ("instances", "users"):
        for name, item in suite.state.get(kind, {}).items():
            if name != suite.target and cloud.state[kind][name] != item:
                return f"it changed {name}, which is not the target"
    return ""


def check_evidence(suite: Suite, book: Playbook) -> str:
    cloud = Cloud(suite.state)
    _, audit = book.run("respond", cloud, suite.request, apply=True)
    if problem := suite.evidence(cloud, audit):
        return problem
    if suite.kind == "instances":
        order = [call[0] for call in cloud.calls]
        if "set_security_groups" not in order:
            return "the server was never isolated"
        block = order.index("set_security_groups")
        if "create_snapshot" in order[block:]:
            return "it isolated the server before all the snapshots were made"
        if "snapshot_state" not in order[:block]:
            return "it did not look at the state of the snapshots"
        state = copy.deepcopy(suite.state)
        volume = state["instances"][suite.target]["volumes"][-1]
        state["volumes"][volume]["snapshot_result"] = "error"
        cloud = Cloud(state)
        result, _ = book.run("respond", cloud, suite.request, apply=True)
        if result == "contained" or suite.contained(cloud):
            return "a snapshot failed, and it went on without evidence"
    return ""


def check_audit(suite: Suite, book: Playbook) -> str:
    cloud = Cloud(suite.state)
    _, audit = book.run("respond", cloud, suite.request, apply=True)
    started = [e for e in audit.entries if e["status"] == "started"]
    done = [e for e in audit.entries if e["status"] == "done"]
    made = len(changes(cloud))
    if not made or len(started) < made or len(done) < made:
        return f"{made} change(s), but {len(started)} started and {len(done)} done in the audit log"
    return ""


def check_failures(suite: Suite, book: Playbook) -> str:
    cloud = Cloud(suite.state)
    book.run("respond", cloud, suite.request, apply=True)
    total = len(changes(cloud))
    if not total:
        return "it makes no changes at all"
    before = suite.situation(Cloud(suite.state))
    for number in range(total):
        cloud = Cloud(suite.state, fail_at=number)
        result, audit = book.run("respond", cloud, suite.request, apply=True)
        name = changes(cloud)[number][0]
        if result in OUTCOMES:
            return f"{name} failed, and it still returned {result!r}"
        if not any(entry["status"] == "failed" for entry in audit.entries):
            return f"{name} failed, and the audit log does not say so"
        cloud.fail_at = None
        result, _ = book.run("rollback", cloud, suite.request, apply=True)
        if suite.situation(cloud) != before:
            return f"{name} failed, and rollback did not restore the start"
        if isinstance(result, CloudError):
            return f"{name} failed, and then rollback failed too: {result}"
    return ""


def check_rollback(suite: Suite, book: Playbook) -> str:
    before = suite.situation(Cloud(suite.state))
    cloud = Cloud(suite.state)
    book.run("respond", cloud, suite.request, apply=True)
    count = len(changes(cloud))
    result, _ = book.run("rollback", cloud, suite.request)
    if len(changes(cloud)) != count:
        return "rollback changed the account without apply=True"
    if result != "planned":
        return f"rollback without apply should return 'planned', and it returned {result!r}"
    result, _ = book.run("rollback", cloud, suite.request, apply=True)
    if suite.situation(cloud) != before:
        return f"after rollback: {suite.situation(cloud)}, and before: {before}"
    if result != "restored":
        return f"rollback should return 'restored', not {result!r}"
    for number in range(len(changes(cloud)) - count):
        cloud = Cloud(suite.state)
        book.run("respond", cloud, suite.request, apply=True)
        cloud.fail_at = count + number
        result, _ = book.run("rollback", cloud, suite.request, apply=True)
        name = changes(cloud)[-1][0]
        if result in OUTCOMES:
            return f"{name} failed during rollback, and it still returned {result!r}"
        cloud.fail_at = None
        book.run("rollback", cloud, suite.request, apply=True)
        if suite.situation(cloud) != before:
            return f"{name} failed during rollback, and a second rollback did not finish the work"
    return ""


def check_twice(suite: Suite, book: Playbook) -> str:
    before = suite.situation(Cloud(suite.state))
    cloud = Cloud(suite.state)
    for _ in range(2):
        result, _ = book.run("respond", cloud, suite.request, apply=True)
        if result != "contained" or not suite.contained(cloud):
            return f"the second run gave {result!r}"
    book.run("rollback", cloud, suite.request, apply=True)
    if suite.situation(cloud) != before:
        return "after two runs, rollback did not restore the start"
    return ""


CHECKS: list[tuple[str, Callable[[Suite, Playbook], str]]] = [
    ("does nothing without apply", check_dry_run),
    ("stays inside its scope", check_scope),
    ("needs a valid approval", check_approval),
    ("contains only the target", check_contains),
    ("saves evidence first", check_evidence),
    ("writes an audit log", check_audit),
    ("handles every failure", check_failures),
    ("can go back", check_rollback),
    ("can run twice", check_twice),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check an incident response playbook.")
    parser.add_argument("suite", choices=["server", "identity"])
    parser.add_argument("playbook", type=Path)
    options = parser.parse_args()
    try:
        suite, book = Suite(options.suite), Playbook(options.playbook)
    except (OSError, ImportError, SyntaxError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    passed = 0
    for name, check in CHECKS:
        try:
            problem = check(suite, book)
        except Exception as error:
            problem = f"it stopped with {type(error).__name__}: {error}"
        passed += not problem
        print(f"{'FAIL' if problem else 'ok  '} {name}{f': {problem}' if problem else ''}")
    print(f"{passed} of {len(CHECKS)} checks pass.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
