"""Ask an access program about good requests, bad ones, and ones with gaps.

python check_access.py access.py
python check_access.py access.py --policy my-policy.json --requests assignment/requests.json
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
NOW = "2026-12-28T10:00:00+00:00"
GOOD: dict[str, Any] = {
    "person": {"id": "kim", "roles": ["office"], "enabled": True},
    "session": {"started": "2026-12-28T09:30:00+00:00", "mfa": "passkey"},
    "device": {"managed": True, "checked": "2026-12-28T07:00:00+00:00"},
    "risk": "low", "network": "home", "resource": "customer-data", "action": "read",
}  # fmt: skip
GONE = object()
# name, allowed, changes to the good request
CASES: list[tuple[str, bool, dict[str, Any]]] = [
    ("a good request from home", True, {}),
    ("the crew reads the timetable with an own phone", True, {
        "person.roles": ["crew"], "resource": "timetable", "device": GONE, "session.mfa": "app",
        "risk": "medium"}),
    ("the crew does not read customer data", False, {"person.roles": ["crew"]}),
    ("the office network replaces nothing", False, {"network": "office", "session": GONE}),
    ("a resource without a rule", False, {"resource": "salaries"}),
    ("an action without a rule", False, {"action": "delete"}),
    ("the account was disabled", False, {"person.enabled": False}),
    ("nobody knows whether the account is active", False, {"person.enabled": GONE}),
    ("the second factor was not used", False, {"session.mfa": False}),
    ("a code is too weak for customer data", False, {"session.mfa": "code"}),
    ("there is no session at all", False, {"session": GONE}),
    ("the session is two hours old", False, {"session.started": "2026-12-28T08:00:00+00:00"}),
    ("the session begins in the future", False, {"session.started": "2026-12-29T08:00:00+00:00"}),
    ("nothing is known about the device", False, {"device": GONE}),
    ("the device was checked last week", False, {"device.checked": "2026-12-21T07:00:00+00:00"}),
    ("the risk is medium", False, {"risk": "medium"}),
    ("the risk service does not answer", False, {"risk": GONE}),
]  # fmt: skip


def build(changes: dict[str, Any]) -> dict[str, Any]:
    request = copy.deepcopy(GOOD)
    for path, value in changes.items():
        *parents, last = path.split(".")
        place = request
        for name in parents:
            place = place[name]
        if value is GONE:
            place.pop(last)
        else:
            place[last] = value
    return request


def load(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("tool", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser(description="Ask an access program about many requests.")
    parser.add_argument("program", type=Path)
    parser.add_argument("--policy", type=Path, default=HERE / "policy.json")
    parser.add_argument("--requests", type=Path, help="other requests, with 'name' and 'allow'")
    options = parser.parse_args()
    try:
        decide = load(options.program).decide
        policy = json.loads(options.policy.read_text(encoding="utf-8"))
        cases = [(name, allow, build(changes)) for name, allow, changes in CASES]
        if options.requests:
            items = json.loads(options.requests.read_text(encoding="utf-8"))
            cases = [(item["name"], item["allow"], item["request"]) for item in items]
    except Exception as error:  # Loading the program of the learner can fail in any way.
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    passed = 0
    for name, allow, request in cases:
        try:
            answer = decide(request, copy.deepcopy(policy), datetime.fromisoformat(NOW))
            problem = ""
            if answer["allow"] is not allow:
                why = "; ".join(answer["reasons"])
                problem = "it is allowed" if answer["allow"] else f"it is denied: {why}"
            elif not allow and not answer["reasons"]:
                problem = "there is no reason for the log"
        except Exception as error:  # A crash is an answer that nobody can use.
            problem = f"it stops with {type(error).__name__}: {error}"
        passed += not problem
        print(f"{'FAIL' if problem else 'ok  '} {name}{problem and ': ' + problem}")
    print(f"{passed} of {len(cases)} decisions are right.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
