"""Check a folder of log files with its chain of digests.

    python digests.py my-case/trail --last CHECKSUM

There is one digest for each hour. It holds the checksums of the log files of
this hour, and the checksum of the digest before it. The last checksum must
come from another place. An attacker who can write into the folder can also
write a new chain, but not into your notebook.

AWS CloudTrail does the same and also signs each digest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a chain of digests.")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--last", required=True)
    options = parser.parse_args()
    problems, previous, listed = 0, "", set()
    try:
        digests = sorted((options.folder / "digests").glob("*.json"))
        if not digests:
            raise ValueError("there are no digests")
        for path in digests:
            digest = json.loads(path.read_text(encoding="utf-8"))
            notes = [] if digest["previous"] == previous else ["the chain is broken before this"]
            for name, known in digest["files"].items():
                file = options.folder / Path(name).name
                listed.add(file.name)
                if not file.is_file():
                    notes.append(f"{name} is gone")
                elif checksum(file) != known:
                    notes.append(f"{name} was changed")
            problems += bool(notes)
            good = (
                f"{len(digest['files'])} log file(s)" if digest["files"] else "nothing was logged"
            )
            print(f"{'LOOK' if notes else 'ok  '} {path.stem}: {'; '.join(notes) or good}")
            previous = checksum(path)
        unknown = sorted(p.name for p in options.folder.glob("*.json") if p.name not in listed)
    except KeyError as error:
        print(f"error: {error} is missing in a digest", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for name in unknown:
        print(f"LOOK {name} is in no digest")
    same = previous == options.last
    print(f"{'ok  ' if same else 'LOOK'} last digest: {'as' if same else 'not as'} in the notebook")
    problems += len(unknown) + (not same)
    print(f"{problems} problem(s).")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
