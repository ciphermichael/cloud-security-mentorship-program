"""Try your judgement of intelligence on known cases.

python check_intel.py enrich.py
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path

INTEL = Path(__file__).resolve().parent / "intel"


def main() -> int:
    parser = argparse.ArgumentParser(description="Try a judgement of intelligence.")
    parser.add_argument("program", type=Path)
    parser.add_argument("--cases", type=Path, default=INTEL / "cases.json")
    options = parser.parse_args()
    results: list[tuple[str, str]] = []
    try:
        cases = json.loads(options.cases.read_text(encoding="utf-8"))
        feeds = {
            feed["name"]: feed
            for feed in (
                json.loads(path.read_text(encoding="utf-8")) for path in INTEL.glob("feed-*.json")
            )
        }
        shared = json.loads((INTEL / "shared.json").read_text(encoding="utf-8"))
        spec = importlib.util.spec_from_file_location("learner", options.program)
        if spec is None or spec.loader is None:
            raise ValueError(f"{options.program} is not a Python file")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for case in cases["judge"]:
            asked = [feeds[name] for name in case["feeds"]]
            when = datetime.fromisoformat(case["when"])
            try:
                said = module.judge(case["value"], when, asked, shared)[0]
            except Exception as error:  # The judgement is the learner's own program.
                said = type(error).__name__
            note = "" if said == case["verdict"] else f": {said}, and not {case['verdict']}"
            results.append((case["name"], note))
        for label, audience, expected in cases["share"]:
            try:
                answer = module.may_share(label, audience)
            except Exception as error:  # The same reason as above.
                answer = type(error).__name__
            note = "" if answer is expected else f": {answer}, and not {expected}"
            results.append((f"share {label} with {audience}", note))
    except Exception as error:  # Reading the program of the learner can fail in any way.
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    for name, note in results:
        print(f"{'FAIL' if note else 'ok  '} {name}{note}")
    good = sum(not note for _, note in results)
    print(f"{good} of {len(results)} cases are right.")
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
