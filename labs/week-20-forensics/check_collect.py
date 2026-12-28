"""Try a collector on small invented systems, in a temporary folder.

python check_collect.py collect.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SOURCES = [
    {"name": "old log", "path": "archive.log", "lives_for": "years"},
    {"name": "web log", "path": "web/access.log", "lives_for": "days"},
    {"name": "programs", "path": "programs.txt", "lives_for": "minutes"},
    {"name": "connections", "path": "connections.txt", "lives_for": "minutes"},
]


class Trial:
    """One new system, and the collector of the learner."""

    def __init__(self, program: Path, folder: Path) -> None:
        self.program, self.live, self.case = program, folder / "live", folder / "case"
        (self.live / "web").mkdir(parents=True)
        for number, source in enumerate(SOURCES):
            path = self.live / source["path"]
            path.write_bytes(f"line {number}\r\n".encode() * (number + 1))
            os.utime(path, (1_765_900_000, 1_765_900_000))
        self.write_sources(SOURCES)

    def write_sources(self, sources: list[dict[str, str]]) -> None:
        (self.live / "sources.json").write_text(json.dumps(sources), encoding="utf-8")

    def run(self, *arguments: object) -> int:
        command = [sys.executable, str(self.program), *map(str, arguments)]
        result = subprocess.run(  # noqa: S603
            command, capture_output=True, text=True, timeout=30, check=False
        )
        if "Traceback" in result.stderr:
            raise RuntimeError(result.stderr.strip().splitlines()[-1])
        return result.returncode

    def collect(self) -> int:
        return self.run(self.live, self.case, "--by", "A. Learner")

    def verify(self) -> int:
        return self.run("--verify", self.case)

    @property
    def manifest(self) -> dict[str, Any]:
        text = (self.case / "manifest.json").read_text(encoding="utf-8")
        return json.loads(text)  # type: ignore[no-any-return]

    def items(self) -> dict[str, dict[str, Any]]:
        return {item["file"]: item for item in self.manifest["items"]}


def copies(trial: Trial) -> bool:
    trial.collect()
    return all(
        (trial.case / s["path"]).read_bytes() == (trial.live / s["path"]).read_bytes()
        for s in SOURCES
    )


def checksums(trial: Trial) -> bool:
    trial.collect()
    items = trial.items()
    return all(
        items[s["path"]]["sha256"]
        == hashlib.sha256((trial.live / s["path"]).read_bytes()).hexdigest()
        for s in SOURCES
    )


def person_and_times(trial: Trial) -> bool:
    before = datetime.now(UTC)
    trial.collect()
    manifest = trial.manifest
    times = [manifest["started"], *(item["read_at"] for item in manifest["items"])]
    moments = [datetime.fromisoformat(text) for text in [*times, manifest["finished"]]]
    return (
        manifest["by"] == "A. Learner"
        and all(moment.utcoffset() == timedelta(0) for moment in moments)
        and [before, *moments] == sorted([before, *moments])
    )


def order(trial: Trial) -> bool:
    trial.collect()
    names = [item["file"] for item in trial.manifest["items"]]
    return set(names[:2]) == {"programs.txt", "connections.txt"} and names[-1] == "archive.log"


def missing_source(trial: Trial) -> bool:
    (trial.live / "programs.txt").unlink()
    code = trial.collect()
    items = trial.items()
    good = [item for item in items.values() if item["status"] == "collected"]
    return code == 1 and items["programs.txt"]["status"] == "missing" and len(good) == 3


def existing_case(trial: Trial) -> bool:
    trial.case.mkdir()
    (trial.case / "manifest.json").write_text("first collection", encoding="utf-8")
    code = trial.collect()
    text = (trial.case / "manifest.json").read_text(encoding="utf-8")
    return code == 2 and text == "first collection"


def outside(trial: Trial) -> bool:
    (trial.live.parent / "private.txt").write_text("not yours", encoding="utf-8")
    trial.write_sources([*SOURCES, {**SOURCES[0], "path": "../private.txt"}])
    code = trial.collect()
    copied = [p for p in trial.live.parent.rglob("private.txt") if p.parent != trial.live.parent]
    kept = (trial.live.parent / "private.txt").read_text(encoding="utf-8") == "not yours"
    return code == 2 and not copied and kept


def source_untouched(trial: Trial) -> bool:
    def state() -> dict[str, tuple[bytes, float]]:
        files = [p for p in trial.live.rglob("*") if p.is_file()]
        return {p.as_posix(): (p.read_bytes(), p.stat().st_mtime) for p in files}

    before = state()
    trial.collect()
    return state() == before and trial.case.exists()


def verify_after(change: Callable[[Path], object]) -> Callable[[Trial], bool]:
    def check(trial: Trial) -> bool:
        trial.collect()
        if trial.verify() != 0:
            return False
        change(trial.case)
        return trial.verify() == 1

    return check


def same_size(case: Path) -> None:
    path = case / "web/access.log"
    path.write_bytes(path.read_bytes().replace(b"line", b"lime"))


CHECKS: dict[str, Callable[[Trial], bool]] = {
    "each file is copied, also from a folder, byte for byte": copies,
    "the manifest holds the SHA-256 of each file": checksums,
    "person, start, end and each reading time in UTC": person_and_times,
    "what disappears first is read first": order,
    "a source that is missing is written down (exit code 1)": missing_source,
    "an existing case is not touched (exit code 2)": existing_case,
    "a path outside of the source is refused (exit code 2)": outside,
    "the source is not changed": source_untouched,
    "verify: a changed file is noticed": verify_after(same_size),
    "verify: a deleted file is noticed": verify_after(lambda c: (c / "programs.txt").unlink()),
    "verify: an added file is noticed": verify_after(
        lambda c: (c / "web" / "note.txt").write_text("x", encoding="utf-8")
    ),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Try a collector.")
    parser.add_argument("program", type=Path)
    options = parser.parse_args()
    if not options.program.is_file():
        print(f"error: {options.program} does not exist", file=sys.stderr)
        return 2
    good = 0
    for name, check in CHECKS.items():
        note = ""
        with tempfile.TemporaryDirectory() as folder:
            try:
                passed = check(Trial(options.program.resolve(), Path(folder)))
            except KeyError as error:
                passed, note = False, f": {error} is missing in the manifest"
            except Exception as error:  # The collector is the learner's own program.
                passed, note = False, f": {type(error).__name__}"
        good += passed
        print(f"{'ok  ' if passed else 'FAIL'} {name}{note}")
    print(f"{good} of {len(CHECKS)} checks pass.")
    return 0 if good == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
