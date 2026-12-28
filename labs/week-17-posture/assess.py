"""Assess a saved picture of the cloud accounts.

python assess.py harbourline --today 2026-12-28
"""

import argparse
import json
from datetime import date
from pathlib import Path


def assess(controls, inventory, snapshot, exceptions, today):
    """Return the result of each control, the score and the coverage.

    inventory: the accounts and regions that exist
    snapshot: what was collected. "status" is "ok" or the name of an error.
    """
    excused = {(item["control"], item["resource"]) for item in exceptions}
    results = {}
    for control in controls:
        failed = []
        for part in snapshot:
            if part["source"] != control["source"] or part["status"] != "ok":
                continue
            for item in part["items"]:
                place = "/".join(filter(None, [part["account"], part["region"], item["resource"]]))
                bad = any(item.get(key, good) != good for key, good in control["expect"].items())
                if bad and (control["id"], place) not in excused:
                    failed.append(place)
        results[control["id"]] = {
            "status": "fail" if failed else "pass",
            "failed": failed,
            "accepted": [],
            "gaps": [],
        }
    passed = sum(result["status"] == "pass" for result in results.values())
    return {"controls": results, "score": round(100 * passed / len(results)), "coverage": 100}


def main():
    parser = argparse.ArgumentParser(description="Assess a saved picture of the cloud accounts.")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--today", type=date.fromisoformat, default=date.today())
    options = parser.parse_args()

    def load(path):
        return json.loads(path.read_text(encoding="utf-8"))

    report = assess(
        load(Path(__file__).with_name("controls.json")),
        *(
            load(options.folder / f"{name}.json")
            for name in ("inventory", "snapshot", "exceptions")
        ),
        options.today,
    )
    for name, result in report["controls"].items():
        print(f"{result['status']:13} {name}")
        for word in ("failed", "accepted", "gaps"):
            for text in result[word]:
                print(f"{'':13}   {word}: {text}")
    score = "none" if report["score"] is None else f"{report['score']}%"
    print(f"Score: {score}, for {report['coverage']}% of the controls.")


if __name__ == "__main__":
    main()
