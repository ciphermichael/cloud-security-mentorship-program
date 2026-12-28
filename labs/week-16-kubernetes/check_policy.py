"""Try a policy with good and bad cases.

    python check_policy.py pipeline policy cases/pods cases/workloads
    python check_policy.py cluster cases/pods

A file named good-*.yaml must be accepted, and bad-*.yaml must be refused.
"pipeline" asks Conftest. "cluster" asks the practice cluster with a dry run,
so nothing is created. It never uses another cluster.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

CONTEXT = "kind-week16"


def run(*command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        command, capture_output=True, text=True, timeout=60, check=False
    )


def last_line(text: str) -> str:
    return (text.strip().splitlines() or ["no message"])[-1]


def ask_pipeline(policy: Path) -> Callable[[Path], list[str]]:
    def ask(case: Path) -> list[str]:
        result = run("conftest", "test", "--output=json", f"--policy={policy}", str(case))
        try:
            answers = json.loads(result.stdout)
            return [item["msg"] for answer in answers for item in answer.get("failures") or []]
        except (ValueError, KeyError, TypeError):
            raise RuntimeError(last_line(result.stderr or result.stdout)) from None

    return ask


def ask_cluster(case: Path) -> list[str]:
    result = run(
        "kubectl", f"--context={CONTEXT}", "create", "--dry-run=server", f"--filename={case}"
    )
    if result.returncode == 0:
        return []
    # Another reason, such as a missing namespace, says nothing about this policy.
    if "ValidatingAdmissionPolicy" not in result.stderr:
        raise RuntimeError(last_line(result.stderr))
    return [last_line(result.stderr)]


def main() -> int:
    parser = argparse.ArgumentParser(description="Try a policy with good and bad cases.")
    where = parser.add_subparsers(dest="where", required=True)
    pipeline = where.add_parser("pipeline", help="ask Conftest")
    pipeline.add_argument("policy", type=Path)
    cluster = where.add_parser("cluster", help="ask the practice cluster")
    for command in (pipeline, cluster):
        command.add_argument("cases", type=Path, nargs="+", help="folders with cases")
    options = parser.parse_args()

    ask = ask_pipeline(options.policy) if options.where == "pipeline" else ask_cluster
    passed = total = 0
    try:
        for folder in options.cases:
            files = sorted(folder.glob("*.yaml"))
            if not files:
                raise ValueError(f"there are no cases in {folder}")
            for case in files:
                kind = case.name.split("-")[0]
                if kind not in ("good", "bad"):
                    raise ValueError(f"{case.name} must start with good- or bad-")
                refused = ask(case)
                right = bool(refused) == (kind == "bad")
                total += 1
                passed += right
                note = "" if right else f": refused, {refused[0]}" if refused else ": accepted"
                print(f"{'ok  ' if right else 'FAIL'} {case.stem}{note}")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{passed} of {total} cases end well.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
