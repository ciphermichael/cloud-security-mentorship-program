"""Test an audit script against folders with known contents.

    python3 check_audit.py path/to/audit.sh

The rules are in the week 1 assignment. Your script runs only on temporary
folders created here.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

# Built from two parts so that secret scanners do not report this file.
FAKE_KEY = "AKIA" + "EXAMPLE1EXAMPLE2"


@dataclass
class Case:
    name: str
    files: dict[str, tuple[str, int]]
    expected: list[str] = field(default_factory=list)
    code: int = 0


CASES = [
    Case("nothing wrong", {"a.txt": ("hello", 0o644), "run.sh": ("", 0o755)}),
    Case("world-writable file", {"b/run.sh": ("", 0o777)}, ["WORLD-WRITABLE b/run.sh"], 1),
    Case("key others can read", {"web.pem": ("x", 0o644)}, ["KEY-EXPOSED web.pem"], 1),
    Case("key the group can read", {"id_ed25519": ("x", 0o640)}, ["KEY-EXPOSED id_ed25519"], 1),
    Case("safe key", {"web.key": ("x", 0o600), "id_rsa.pub": ("x", 0o644)}),
    Case("access key in a file", {"c.env": (f"k={FAKE_KEY}\n", 0o600)}, ["SECRET c.env"], 1),
    Case("text that only looks similar", {"d.txt": ("AKIA-short AKIAlowercase\n", 0o600)}),
    Case(
        "spaces and dashes in names",
        {"my files/-x y.key": (FAKE_KEY, 0o666)},
        [
            "KEY-EXPOSED my files/-x y.key",
            "SECRET my files/-x y.key",
            "WORLD-WRITABLE my files/-x y.key",
        ],
        1,
    ),
    Case("folder it cannot enter", {"locked/": ("", 0o000)}, [], 3),
    Case("file it cannot read", {"locked.txt": ("x", 0o000)}, [], 3),
    Case(
        "problem and unreadable file", {"l": ("", 0o000), "w": ("", 0o666)}, ["WORLD-WRITABLE w"], 3
    ),
]


def run(script: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), *arguments], capture_output=True, text=True, timeout=20, check=False
    )


def check(script: Path, case: Case) -> str:
    """Return an empty string if the case passes, or the reason it fails."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder) / "server files"
        root.mkdir()
        for name, (text, mode) in case.files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name.endswith("/"):
                path.mkdir()
            else:
                path.write_text(text, encoding="utf-8")
            path.chmod(mode)
        result = run(script, str(root))
    if FAKE_KEY in result.stdout + result.stderr:
        return "the output shows the secret"
    if result.stdout.splitlines() != sorted(case.expected):
        return f"expected {sorted(case.expected)}, got {result.stdout.splitlines()}"
    if result.returncode != case.code:
        return f"expected exit code {case.code}, got {result.returncode}"
    return ""


def main() -> int:
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        print("usage: python3 check_audit.py path/to/audit.sh", file=sys.stderr)
        return 2
    script = Path(sys.argv[1]).resolve()
    problems = [(case.name, check(script, case)) for case in CASES]
    for arguments in ((), ("/no/such/folder",)):
        name = "missing folder" if arguments else "no argument"
        code = run(script, *arguments).returncode
        problems.append((name, "" if code == 2 else f"expected exit code 2, got {code}"))
    for name, problem in problems:
        print(f"{'FAIL' if problem else 'ok  '} {name}{': ' + problem if problem else ''}")
    failed = sum(bool(problem) for _, problem in problems)
    print(f"\n{len(problems) - failed} of {len(problems)} checks pass.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
