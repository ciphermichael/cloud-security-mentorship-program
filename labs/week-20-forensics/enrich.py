"""Ask intelligence feeds about an address or a name.

python enrich.py intel 203.0.113.77 2026-12-17T02:02:11Z
"""

import json
import sys
from datetime import datetime
from pathlib import Path


def judge(value, when, feeds, shared):
    """Return "strong", "weak", "no match" or "unknown", and a list of reasons."""
    for feed in feeds:
        for item in feed.get("indicators", []):
            if item["value"] == value:
                return "strong", [f"{feed['name']} knows it"]
    return "no match", ["clean"]


def may_share(label, audience):
    """May we pass on something with this TLP label?"""
    return True


def load(folder, names=None):
    folder = Path(folder)
    feeds = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("feed-*.json"))]
    shared = json.loads((folder / "shared.json").read_text(encoding="utf-8"))
    return [feed for feed in feeds if names is None or feed["name"] in names], shared


if __name__ == "__main__":
    folder, value, when = sys.argv[1:]
    verdict, reasons = judge(value, datetime.fromisoformat(when), *load(folder))
    print(f"{value}: {verdict}")
    for reason in reasons:
        print(f"  - {reason}")
