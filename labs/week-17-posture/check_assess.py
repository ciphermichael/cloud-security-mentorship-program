"""Try an assessment tool with pictures that are incomplete, old or strange.

    python check_assess.py assess.py

It calls your function assess() with small changes to one good picture, and
looks at the answer. Your tool never sees a real account.
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import sys
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

TODAY = date(2026, 12, 28)
INVENTORY = [
    {"account": "one", "regions": ["north", "south"]},
    {"account": "two", "regions": ["north"]},
]
CONTROLS = [
    {"id": "db", "title": "Encrypted", "source": "db", "scope": "region", "expect": {"safe": True}},
    {"id": "mfa", "title": "MFA", "source": "mfa", "scope": "account", "expect": {"on": True}},
]
PLACES = {
    "db": [("one", "north"), ("one", "south"), ("two", "north")],
    "mfa": [("one", None), ("two", None)],
}
EXCEPTION = {
    "control": "db", "resource": "one/north/x", "reason": "A test system without personal data.",
    "owner": "ann", "approved_by": "bo", "expires": "2027-02-01",
}  # fmt: skip


def good() -> list[dict[str, Any]]:
    fields = {"db": {"safe": True}, "mfa": {"on": True}}
    return [
        {"source": source, "account": account, "region": region, "status": "ok",
         "collected_at": "2026-12-27T06:00:00Z", "items": [{"resource": "x", **fields[source]}]}
        for source, places in PLACES.items() for account, region in places
    ]  # fmt: skip


class Case:
    def __init__(self, assess: Callable[..., dict[str, Any]]) -> None:
        self.assess = assess

    def __call__(self, change: Callable[[list[Any]], Any] | None = None, *exceptions: Any) -> Any:
        snapshot = good()
        if change:
            change(snapshot)
        return self.assess(
            copy.deepcopy(CONTROLS), copy.deepcopy(INVENTORY), snapshot, list(exceptions), TODAY
        )


def fail_first(snapshot: list[Any]) -> None:
    snapshot[0]["items"][0]["safe"] = False


def status(report: Any) -> str:
    return report["controls"]["db"]["status"]


def expect(right: bool, message: str) -> str:
    return "" if right else message


def all_good(run: Case) -> str:
    report = run()
    return expect(
        status(report) == "pass" and report["score"] == 100 == report["coverage"],
        "it does not pass",
    )


def finds_fault(run: Case) -> str:
    report = run(fail_first)
    result = report["controls"]["db"]
    right = (
        result["status"] == "fail" and result["failed"] == ["one/north/x"] and report["score"] == 50
    )
    return expect(right, "the fault is not reported, or the score is not 50")


def gap(change: Callable[[list[Any]], Any]) -> Callable[[Case], str]:
    def check(run: Case) -> str:
        report = run(change)
        result = report["controls"]["db"]
        if result["status"] != "not assessed":
            return f"the status is '{result['status']}'"
        if not result["gaps"]:
            return "'gaps' does not say what is missing"
        return expect(report["coverage"] == 50, f"the coverage is {report['coverage']}%, not 50%")

    return check


def fault_and_gap(run: Case) -> str:
    def change(snapshot: list[Any]) -> None:
        fail_first(snapshot)
        snapshot[1]["status"] = "AccessDenied"

    result = run(change)["controls"]["db"]
    return expect(
        result["status"] == "fail" and bool(result["gaps"]), "it must fail and also name the gap"
    )


def nothing_there(run: Case) -> str:
    def change(snapshot: list[Any]) -> None:
        for part in snapshot[:3]:
            part["items"] = []

    report = run(change)
    if status(report) != "not applicable":
        return f"the status is '{status(report)}'"
    return expect(
        report["coverage"] == 100 == report["score"], "it must not change score or coverage"
    )


def blind(run: Case) -> str:
    def change(snapshot: list[Any]) -> None:
        for part in snapshot:
            part.update(status="AccessDenied", items=[])

    report = run(change)
    return expect(
        report["score"] is None and report["coverage"] == 0, f"the score is {report['score']}"
    )


def valid_exception(run: Case) -> str:
    report = run(fail_first, EXCEPTION)
    result = report["controls"]["db"]
    if result["status"] != "accepted" or result["accepted"] != ["one/north/x"]:
        return f"the status is '{result['status']}'"
    return expect(report["score"] == 50, "an accepted risk must not improve the score")


def refused(**changes: str) -> Callable[[Case], str]:
    def check(run: Case) -> str:
        return expect(
            status(run(fail_first, {**EXCEPTION, **changes})) == "fail", "the exception counts"
        )

    return check


def drop(snapshot: list[Any]) -> None:
    del snapshot[1]


def forbid(snapshot: list[Any]) -> None:
    snapshot[1].update(status="AccessDenied", items=[])


def age(snapshot: list[Any]) -> None:
    snapshot[1]["collected_at"] = "2026-11-01T06:00:00Z"


def forget_field(snapshot: list[Any]) -> None:
    del snapshot[1]["items"][0]["safe"]


CHECKS: list[tuple[str, Callable[[Case], str]]] = [
    ("complete and good evidence passes", all_good),
    ("a fault is found", finds_fault),
    ("access denied is not a pass", gap(forbid)),
    ("a region that nobody asked is not a pass", gap(drop)),
    ("evidence older than 30 days is not a pass", gap(age)),
    ("a missing value is not a pass", gap(forget_field)),
    ("a fault counts, although something is missing", fault_and_gap),
    ("nothing to check is 'not applicable'", nothing_there),
    ("without evidence there is no score", blind),
    ("a valid exception is shown and not hidden", valid_exception),
    ("an exception ends", refused(expires="2026-12-27")),
    ("an exception lasts at most 180 days", refused(expires="2028-01-01")),
    ("an exception needs an owner", refused(owner="")),
    ("nobody approves their own exception", refused(approved_by="ann")),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Try an assessment tool.")
    parser.add_argument("tool", type=Path, help="your assess.py")
    options = parser.parse_args()
    try:
        spec = importlib.util.spec_from_file_location("tool", options.tool)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {options.tool}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        run = Case(module.assess)
    except Exception as error:  # Loading the program of the learner can fail in any way.
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    passed = 0
    for name, check in CHECKS:
        try:
            problem = check(run)
        except Exception as error:  # A crash is a failed check, not the end.
            problem = f"it stops with {type(error).__name__}: {error}"
        passed += not problem
        print(f"{'FAIL' if problem else 'ok  '} {name}{problem and ': ' + problem}")
    print(f"{passed} of {len(CHECKS)} checks pass.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
