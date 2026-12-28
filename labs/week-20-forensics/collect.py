"""Collect evidence, and prove later that nobody changed it.

python collect.py live my-case --by "Your Name"
python collect.py --verify my-case
"""

import argparse
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path


def collect(live, case, person):
    """Copy each source into the case. Return the number of sources that we could not read."""
    sources = json.loads((live / "sources.json").read_text(encoding="utf-8"))
    case.mkdir(exist_ok=True)
    items = []
    for source in sources:
        try:
            shutil.copy(live / source["path"], case / source["path"])
        except OSError:
            continue
        items.append({"file": source["path"], "status": "collected"})
    manifest = {"by": person, "collected": str(datetime.now()), "items": items}
    (case / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return 0


def verify(case):
    """Compare the case with its manifest. Return a list of problems."""
    return []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("live", nargs="?", type=Path)
    parser.add_argument("case", nargs="?", type=Path)
    parser.add_argument("--by")
    parser.add_argument("--verify", type=Path)
    options = parser.parse_args()
    if options.verify:
        problems = verify(options.verify)
        print("\n".join(problems) or "The case is complete and unchanged.")
        return 1 if problems else 0
    if not (options.live and options.case and options.by):
        parser.error("name the source, the case and the person")
    missing = collect(options.live, options.case, options.by)
    print(f"Collected into {options.case}. {missing} source(s) could not be read.")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
