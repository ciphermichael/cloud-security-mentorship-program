"""Put the records of a case into one order.

python timeline.py my-case
"""

import csv
import json
import sys
from datetime import UTC, datetime
from pathlib import Path


def utc(source, text, clocks):
    """The true time of a record. Each source writes its time in its own way."""
    if text.isdigit():
        return datetime.fromtimestamp(int(text), UTC)
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def read(case):
    """Yield source, number of the record, time as written, and text."""
    case = Path(case)
    for source in ("web", "jump"):
        lines = (case / f"{source}.log").read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, 1):
            yield source, f"{source}:{number}", line[:19], line[20:]
    for path in sorted((case / "trail").glob("*.json")):
        for event in json.loads(path.read_text(encoding="utf-8")):
            text = f"{event['who']} from {event['ip']}: {event['action']} {event['what']}"
            yield "trail", event["id"], event["time"], text
    for source in ("siem", "runtime"):
        for line in (case / f"{source}.jsonl").read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            yield source, event["id"], event["time"], event["text"]
    with (case / "metrics.csv").open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            yield "metrics", row["id"], row["hour_begins"], f"{row['bucket']}: {row['MB']} MB read"


def rows(case):
    clocks = json.loads((Path(case) / "clocks.json").read_text(encoding="utf-8"))
    return sorted((utc(source, text, clocks), ref, what) for source, ref, text, what in read(case))


if __name__ == "__main__":
    for time, ref, what in rows(sys.argv[1]):
        print(f"{time:%Y-%m-%dT%H:%M:%SZ}  {ref:<8} {what}")
