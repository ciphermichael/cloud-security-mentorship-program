"""Check a keycheck tool against the week 3 assignment.

    python assignment/acceptance.py path/to/keycheck.py

It runs your tool as a user would, on small files with known answers.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HEADER = "user,key_id,status,created,last_used,note\n"
SECRET = "Not-A-Real-Password"  # noqa: S105

# Name, rows, expected (check, resource, status), expected exit code
CASES: list[tuple[str, str, list[tuple[str, str, str]], int]] = [
    (
        "a healthy key",
        "amir,K1,Active,2026-11-01,2026-11-30,\n",
        [("KEY-01", "amir/K1", "PASS"), ("KEY-02", "amir/K1", "PASS")],
        0,
    ),
    (
        "an old key",
        "app,K2,Active,2025-01-01,2026-11-30,\n",
        [("KEY-01", "app/K2", "FAIL"), ("KEY-02", "app/K2", "PASS")],
        1,
    ),
    (
        "a key that was never used",
        "test,K3,Active,2026-10-01,never,\n",
        [("KEY-01", "test/K3", "PASS"), ("KEY-02", "test/K3", "FAIL")],
        1,
    ),
    (
        "a new key that was never used",
        "new,K4,Active,2026-11-28,never,\n",
        [("KEY-01", "new/K4", "PASS"), ("KEY-02", "new/K4", "PASS")],
        0,
    ),
    (
        "an inactive key",
        "gone,K5,Inactive,2020-01-01,2020-02-01,\n",
        [("KEY-01", "gone/K5", "PASS"), ("KEY-02", "gone/K5", "PASS")],
        0,
    ),
    (
        "a date that cannot be read",
        "old,K6,Active,unknown,2026-11-30,\n",
        [("KEY-01", "old/K6", "ERROR"), ("KEY-02", "old/K6", "PASS")],
        3,
    ),
    (
        "one failure and one error",
        "a,K7,Active,2025-01-01,2026-11-30,\nb,K8,Active,2026-11-01,soon,\n",
        [
            ("KEY-01", "a/K7", "FAIL"),
            ("KEY-01", "b/K8", "PASS"),
            ("KEY-02", "a/K7", "PASS"),
            ("KEY-02", "b/K8", "ERROR"),
        ],
        1,
    ),
]


def run(tool: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(tool), *arguments],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def simplify(output: str) -> list[tuple[str, str, str]]:
    items: list[dict[str, Any]] = json.loads(output)
    return sorted((item["check_id"], item["resource"], item["status"]) for item in items)


def problem_with(result: subprocess.CompletedProcess[str], expected: Any, code: int) -> str:
    try:
        actual = simplify(result.stdout)
    except (ValueError, KeyError, TypeError) as error:
        return f"the output is not the JSON list described in the assignment ({error!r})"
    if actual != sorted(expected):
        return f"expected {sorted(expected)}, got {actual}"
    if result.returncode != code:
        return f"expected exit code {code}, got {result.returncode}"
    return ""


def check(tool: Path, folder: Path) -> list[tuple[str, str]]:
    path = folder / "keys.csv"
    results = []
    for name, rows, expected, code in CASES:
        path.write_text(HEADER + rows, encoding="utf-8")
        result = run(tool, str(path), "--as-of", "2026-12-01")
        results.append((name, problem_with(result, expected, code)))

    path.write_text(f"{HEADER}x,K9,Active,bad,bad,{SECRET}\n", encoding="utf-8")
    result = run(tool, str(path), "--as-of", "2026-12-01")
    if SECRET in result.stdout + result.stderr:
        leak = "the note column was printed"
    else:
        leak = "" if result.returncode == 3 else f"expected exit code 3, got {result.returncode}"
    results.append(("notes stay private", leak))

    path.write_text("user,key_id\nx,K10\n", encoding="utf-8")
    for name, target in (("missing columns", path), ("missing file", folder / "none.csv")):
        result = run(tool, str(target), "--as-of", "2026-12-01")
        if result.returncode != 2:
            reason = f"expected exit code 2, got {result.returncode}"
        elif "Traceback" in result.stderr or not result.stderr.strip():
            reason = "expected a short message on standard error, without a traceback"
        else:
            reason = ""
        results.append((name, reason))
    return results


def main() -> int:
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        print("usage: python assignment/acceptance.py path/to/keycheck.py", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as folder:
        results = check(Path(sys.argv[1]).resolve(), Path(folder))
    for name, reason in results:
        print(f"{'FAIL' if reason else 'ok  '} {name}{': ' + reason if reason else ''}")
    failed = sum(bool(reason) for _, reason in results)
    print(f"\n{len(results) - failed} of {len(results)} checks pass.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
