# Lab guide: what happened on the night of 17 December?

<!-- lab: labs/week-20-forensics -->

At 04:05 UTC, an alarm wakes R. Lind of Harbourline Ferries. Two minutes later the container of the booking page is stopped. In the morning, the management asks: "What did they take? Are they still inside? Are you sure?"

The case is invented. All addresses belong to ranges for documentation.

| Part | Task | Needs | Cost |
| --- | --- | --- | --- |
| 1 | Collect evidence | Python | Free |
| 2 | Check the logs | Python | Free |
| 3 | Build the timeline, and say how sure you are | Python | Free |
| 4 | Ask intelligence feeds | Python | Free |
| 5 | Write rules for the runtime sensor | Python, and Docker if you have it | Free |

The commands and outputs are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-20-forensics
```

Open a notebook, on paper or in a file. Write down the time and what you do. This is a part of the lab.

## Part 1: collect

The folder `live` plays the part of the running systems. `sources.json` lists what to collect and how long it lives.

**1. Try the collector** of a colleague:

<!-- run -->

```bash
python collect.py live my-first-case --by "A. Learner"
```

<!-- output -->

```text
Collected into my-first-case. 0 source(s) could not be read.
```

It says that nothing is missing. Look into `my-first-case` and compare it with `sources.json`. What would you have told the management?

**2. Look at what a collector must do:**

<!-- run -->

```bash
python check_collect.py collect.py
```

<!-- output -->

```text
FAIL each file is copied, also from a folder, byte for byte: FileNotFoundError
FAIL the manifest holds the SHA-256 of each file: 'sha256' is missing in the manifest
FAIL person, start, end and each reading time in UTC: 'started' is missing in the manifest
FAIL what disappears first is read first
FAIL a source that is missing is written down (exit code 1)
FAIL an existing case is not touched (exit code 2)
FAIL a path outside of the source is refused (exit code 2)
ok   the source is not changed
FAIL verify: a changed file is noticed: FileNotFoundError
FAIL verify: a deleted file is noticed
FAIL verify: an added file is noticed: FileNotFoundError
1 of 11 checks pass.
```

**3. Repair `collect.py`.**

- Each entry of `items` in the manifest has `file`, `status` (`collected` or `missing`) and `read_at`. Collected files also have `sha256`.
- The manifest holds `by`, `started` and `finished`. All times are in UTC, with their zone.
- What lives for minutes comes first, then hours, days and years.
- An existing case and a path outside of the source end the program with exit code 2.
- `verify` finds changed, deleted and added files.

<details>
<summary>One possible answer. Try for 60 minutes first.</summary>

<!-- file: collect.py -->

```python
"""Collect evidence, and prove later that nobody changed it.

python collect.py live my-case --by "Your Name"
python collect.py --verify my-case
"""

import argparse
import hashlib
import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

SOONEST_FIRST = ["minutes", "hours", "days", "years"]


def now():
    return datetime.now(UTC).isoformat()


def checksum(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def collect(live, case, person):
    """Copy each source into the case. Return the number of sources that we could not read."""
    sources = json.loads((live / "sources.json").read_text(encoding="utf-8"))
    sources.sort(key=lambda source: SOONEST_FIRST.index(source["lives_for"]))
    for source in sources:
        if not (live / source["path"]).resolve().is_relative_to(live.resolve()):
            raise ValueError(f"{source['path']} is outside of {live}")
    case.mkdir()  # An existing case is evidence. This line refuses to touch it.
    started, items = now(), []
    for source in sources:
        item = {"file": source["path"], "read_at": now()}
        origin, copy = live / source["path"], case / source["path"]
        try:
            before = checksum(origin)
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origin, copy)
            if checksum(copy) != before:
                raise OSError("it changed while we read it")
            item |= {"status": "collected", "sha256": before, "size": copy.stat().st_size}
        except OSError as error:
            item |= {"status": "missing", "why": error.strerror or str(error)}
        items.append(item)
    manifest = {"by": person, "started": started, "finished": now(), "items": items}
    (case / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return sum(item["status"] == "missing" for item in items)


def verify(case):
    """Compare the case with its manifest. Return a list of problems."""
    manifest = json.loads((case / "manifest.json").read_text(encoding="utf-8"))
    known = {i["file"]: i["sha256"] for i in manifest["items"] if i["status"] == "collected"}
    found = {p.relative_to(case).as_posix(): p for p in case.rglob("*") if p.is_file()}
    found.pop("manifest.json")
    return (
        [f"gone: {name}" for name in sorted(set(known) - set(found))]
        + [f"new: {name}" for name in sorted(set(found) - set(known))]
        + [
            f"changed: {name}"
            for name in sorted(set(known) & set(found))
            if checksum(found[name]) != known[name]
        ]
    )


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
    try:
        missing = collect(options.live, options.case, options.by)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"Collected into {options.case}. {missing} source(s) could not be read.")
    print(f"Write this into your notebook: {checksum(options.case / 'manifest.json')}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
```

`shutil.copy2` also keeps the time of the last change. The read of a file can still change its "last read" time on some systems. This is why real investigators work on a copy or a snapshot.

</details>

<!-- run -->

```bash
python check_collect.py collect.py
```

<!-- output -->

```text
ok   each file is copied, also from a folder, byte for byte
ok   the manifest holds the SHA-256 of each file
ok   person, start, end and each reading time in UTC
ok   what disappears first is read first
ok   a source that is missing is written down (exit code 1)
ok   an existing case is not touched (exit code 2)
ok   a path outside of the source is refused (exit code 2)
ok   the source is not changed
ok   verify: a changed file is noticed
ok   verify: a deleted file is noticed
ok   verify: an added file is noticed
11 of 11 checks pass.
```

**4. Collect the case.** The exit code is 1, because two sources are missing:

<!-- run -->

```bash
python collect.py live my-case --by "A. Learner" || echo "Look into the manifest."
python collect.py --verify my-case
```

Write the checksum of the manifest and the time into your notebook. From now on, only work with a copy or read-only.

**Answer in your notes:**

- Which two sources are missing, and why? One of them is an ordinary loss. The other one is a finding.
- R. Lind stopped the container. What did this save, and what did it destroy?
- The attacker was on this server before your collector. Which of its results do you trust less because of this?

## Part 2: check the logs

The trail records who called the cloud. Each hour also has a digest, with the checksum of the log and of the digest before. The team for the log archive wrote the last checksum into their notebook at 06:00:

<!-- run -->

```bash
python digests.py my-case/trail --last 77fe429d1e5d16253c652f7787dadeae7f7422593797cc2bfdfeada482268565 || true
```

<!-- output -->

```text
ok   2026-12-17T01: 1 log file(s)
LOOK 2026-12-17T02: 2026-12-17T02.json was changed
LOOK 2026-12-17T03: 2026-12-17T03.json is gone
ok   2026-12-17T04: 1 log file(s)
ok   2026-12-17T05: nothing was logged
ok   last digest: as in the notebook
2 problem(s).
```

**Answer in your notes:**

- What do the hours 02 and 03 tell you about the rights of the attacker?
- For which hours may you say, "nothing else happened"?
- Why is "nothing was logged" at 05:00 better than a missing file?
- Change a character in a digest of `my-first-case`, or delete the last digest, and run the tool again there. Then remove `my-first-case`. Why does the last checksum have to come from another place?

## Part 3: build the timeline

**1. Print the timeline**, and look for things that cannot be true:

<!-- run -->

```bash
python timeline.py my-case > my-timeline.txt
python check_timeline.py timeline.py my-case || true
```

<!-- output -->

```text
LOOK jump: 0 of 4 times
ok   metrics: 8 of 8 times
ok   runtime: 12 of 12 times
LOOK siem: 0 of 5 times
ok   trail: 9 of 9 times
LOOK web: 0 of 7 times
ok   the order
29 of 45 records have their true time.
```

According to this list, R. Lind stopped the container before the alarm, and the shell started an hour before the upload.

**2. Read `clocks.json`.** At the collection, somebody compared each clock with a good one: `shown` is what the clock said, and `true` is the real time. The web server writes local time without a zone.

**3. Repair the function `utc`** in `timeline.py`.

<details>
<summary>One possible answer. Try for 30 minutes first.</summary>

<!-- file: timeline.py -->

```python
"""Put the records of a case into one order.

python timeline.py my-case
"""

import csv
import json
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path


def utc(source, text, clocks):
    """The true time of a record. Each source writes its time in its own way."""
    clock = clocks[source]
    if text.isdigit():
        time = datetime.fromtimestamp(int(text), UTC)
    else:
        time = datetime.fromisoformat(text)
        if time.tzinfo is None:
            time = time.replace(tzinfo=timezone(timedelta(hours=clock["hours_ahead_of_utc"])))
    shown, true = (datetime.fromisoformat(clock[name]) for name in ("shown", "true"))
    return (time + (true - shown)).astimezone(UTC)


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
```

The correction assumes that the clock was wrong by the same amount all night. Write this assumption into the report.

</details>

<!-- run -->

```bash
python timeline.py my-case > my-timeline.txt
python check_timeline.py timeline.py my-case
```

<!-- output -->

```text
ok   jump: 4 of 4 times
ok   metrics: 8 of 8 times
ok   runtime: 12 of 12 times
ok   siem: 5 of 5 times
ok   trail: 9 of 9 times
ok   web: 7 of 7 times
ok   the order
45 of 45 records have their true time.
```

**4. Read the timeline from the start to the end.** Mark the first and the last action of the attacker.

**5. Say how sure you are.** `statements.csv` holds nine sentences that people say in the meeting. Give each one a status, the records that show it, and a reason:

| Status | Meaning |
| --- | --- |
| `confirmed` | At least two sources that do not depend on each other show it |
| `likely` | One source shows it, and nothing speaks against it |
| `open` | The evidence is missing, or it does not answer the question |
| `wrong` | The evidence speaks against it |

The records are the names in the second column of the timeline, with a space between them.

<!-- run -->

```bash
python check_statements.py statements.csv | tail -1
```

<!-- output -->

```text
0 of 9 statements are ready.
```

<details>
<summary>One possible answer. Try for 60 minutes first.</summary>

<!-- file: statements.csv -->

```csv
id,statement,status,records,why
S1,Somebody at 203.0.113.77 uploaded a file at 02:02 UTC and got a shell on the web server,confirmed,web:4 r4,The web server and the sensor show the upload and the shell within three seconds
S2,The attacker took the credentials of the role booking-web from the server and used them elsewhere,confirmed,r7 t-8a44,The unknown program asked for credentials and six minutes later the role was used from outside
S3,The attacker read passenger lists between 02:00 and 03:00 UTC,confirmed,t-6344 t-1639 m3,The trail names two files and the storage metrics show twice the usual amount
S4,The attacker made a new key for the user svc-tickets,confirmed,s3 t-4161,The copy in the alarm system shows it and the key was used later. The trail of this hour was changed
S5,The attacker read customer addresses between 03:00 and 04:00 UTC,likely,m6,Only the storage metrics show 1.9 GB. The log of this hour is gone so nobody can name the reader
S6,R. Lind stopped the container before there was an alarm,wrong,jump:4 s4,The clock of the jump host was 250 seconds slow. The stop came 110 seconds after the alarm
S7,The attacker opened exactly one file with customer addresses,open,,The log of this hour is gone and the metrics count megabytes and not files
S8,The attack was the work of a group that a newspaper wrote about in October,open,,Nothing in the case points to a group. An address in a report is not a person
S9,Somebody used the new key after the container was stopped,likely,t-4161 t-6bc0,Only the trail shows it. Its digest is good and the address was never seen before
```

The trail and its copy in the alarm system look like two sources. For S2 they are one, because the copy is made from the trail. The runtime sensor is the second one. For S4, the copy and the later use of the key are two different observations.

</details>

<!-- run -->

```bash
python check_statements.py statements.csv
```

<!-- output -->

```text
ok   S1
ok   S2
ok   S3
ok   S4
ok   S5
ok   S6
ok   S7
ok   S8
ok   S9
9 of 9 statements are ready.
```

**Answer the management** in five sentences: what did they take, are they still inside, and how sure are you? Name the hour for which you cannot answer.

## Part 4: ask intelligence feeds

**1. Ask about an address** that also visited the page that night:

<!-- run -->

```bash
python enrich.py intel 192.0.2.10 2026-12-17T02:15:33Z
```

<!-- output -->

```text
192.0.2.10: no match
  - clean
```

Now read `intel/feed-police.json`. The feed did not answer at all, and the program says "clean".

**2. Try all cases:**

<!-- run -->

```bash
python check_intel.py enrich.py | tail -1
```

<!-- output -->

```text
9 of 21 cases are right.
```

**3. Repair `judge` and `may_share`.**

| Verdict | When |
| --- | --- |
| `strong` | A feed knows the value, it was valid **at the time of the event**, the confidence is 70 or more, and it is not shared by many customers |
| `weak` | A feed knows the value, but one of these is not true |
| `unknown` | No feed knows it, and at least one did not answer, or nobody was asked |
| `no match` | All feeds answered, and nobody knows it |

There is no verdict "clean". The labels of the Traffic Light Protocol say who may read something. See [theory](theory.md) section 4.

<details>
<summary>One possible answer. Try for 45 minutes first.</summary>

<!-- file: enrich.py -->

```python
"""Ask intelligence feeds about an address or a name.

python enrich.py intel 203.0.113.77 2026-12-17T02:02:11Z
"""

import json
import sys
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path


def tidy(value):
    """Reports write addresses so that nobody clicks on them: 203[.]0[.]113[.]77"""
    return value.strip().lower().replace("[.]", ".").rstrip(".")


def is_shared(value, shared):
    if value in shared["names"]:
        return True
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return any(address in ip_network(network) for network in shared["networks"])


def judge(value, when, feeds, shared):
    """Return "strong", "weak", "no match" or "unknown", and a list of reasons."""
    value = tidy(value)
    strong, reasons, silent = False, [], []
    for feed in feeds:
        if feed["status"] != "ok":
            silent.append(f"{feed['name']} did not answer: {feed['status']}")
            continue
        for item in feed["indicators"]:
            if tidy(item["value"]) != value:
                continue
            doubts = []
            if when < datetime.fromisoformat(item["valid_from"]):
                doubts.append("it was not valid yet")
            if when >= datetime.fromisoformat(item["valid_until"]):
                doubts.append("it was not valid any more")
            if item["confidence"] < 70:
                doubts.append(f"the confidence is only {item['confidence']}")
            if is_shared(value, shared):
                doubts.append("many customers share this address")
            strong = strong or not doubts
            reasons.append(f"{feed['name']}: {', '.join(doubts) or 'valid at this time'}")
    if reasons:
        return ("strong" if strong else "weak"), reasons + silent
    if silent or not feeds:
        return "unknown", silent or ["we asked nobody"]
    return "no match", ["no feed knows it. This does not mean that it is harmless."]


AUDIENCES = ["recipients", "organisation", "clients", "community", "everyone"]
WIDEST = {
    "RED": "recipients",
    "AMBER+STRICT": "organisation",
    "AMBER": "clients",
    "GREEN": "community",
    "CLEAR": "everyone",
}


def may_share(label, audience):
    """May we pass on something with this TLP label?"""
    widest = WIDEST.get(label.upper().removeprefix("TLP:"))
    return widest is not None and AUDIENCES.index(audience) <= AUDIENCES.index(widest)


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
```

</details>

<!-- run -->

```bash
python check_intel.py enrich.py | tail -1
python enrich.py intel 203.0.113.77 2026-12-17T02:02:11Z
python enrich.py intel 198.51.100.23 2026-12-17T04:31:18Z
python enrich.py intel 192.0.2.10 2026-12-17T02:15:33Z
```

<!-- output -->

```text
21 of 21 cases are right.
203.0.113.77: strong
  - harbour: valid at this time
  - open: valid at this time
  - police did not answer: timeout after 10 seconds
198.51.100.23: weak
  - harbour: it was not valid any more
  - police did not answer: timeout after 10 seconds
192.0.2.10: unknown
  - police did not answer: timeout after 10 seconds
```

**Answer in your notes:**

- The second address is only `weak`. Is it harmless? What does the timeline say?
- Which of your statements changes because of the feeds, and which one does not?
- The entry about 203.0.113.77 in the feed `harbour` is `AMBER`. May you name it in a public report?

## Part 5: rules for the next night

The sensor saw the shell at 02:02:14. Nobody had a rule for it, and so the alarm came two hours later.

**1. Try the rules** of a colleague on the events of the night:

<!-- run -->

```bash
python check_rules.py rules.yaml my-case || true
```

<!-- output -->

```text
FALSE ALARM A web server starts a shell: r1 runc started sh (health check)
FALSE ALARM A web server starts a shell: r3 crond started sh in backup
attack      A web server starts a shell: r4 gunicorn started sh
FALSE ALARM A web server starts a shell: r10 runc started sh (health check)
FALSE ALARM An unknown program asks for the credentials of the server: r2 python3 connected to 169.254.169.254:80
attack      An unknown program asks for the credentials of the server: r7 .x connected to 169.254.169.254:80
attack      Somebody writes a scheduled task: r8 .x wrote /etc/cron.d/refresh
FALSE ALARM Somebody writes a scheduled task: r11 dpkg wrote /etc/cron.d/logrotate in build
3 of 4 attacks found, 5 false alarm(s).
```

**2. Repair `rules.yaml`:** all four attacks, and no false alarm. Look at the program, its parent and its place, and not only at its name. Keep the names of the rules.

<details>
<summary>One possible answer. Try for 45 minutes first.</summary>

<!-- file: rules.yaml -->

```yaml
# Rules for the runtime sensor, in the language of Falco.

- macro: started
  condition: evt.type in (execve, execveat)

- list: shells
  items: [sh, bash, dash, ash, zsh]

- list: web_servers
  items: [gunicorn, nginx]

# Only our own Python, at its usual place. A name alone is easy to imitate.
- macro: our_program
  condition: proc.exepath = /usr/local/bin/python3

- rule: A web server starts a shell
  desc: A web server has no reason to start a shell.
  condition: started and proc.name in (shells) and proc.pname in (web_servers)
  output: Shell from a web server (parent=%proc.pname container=%container.name)
  priority: CRITICAL

- rule: A program starts from a temporary folder
  desc: Installed programs live elsewhere.
  condition: started and (proc.exepath startswith /tmp/ or proc.exepath startswith /dev/shm/)
  output: Program from a temporary folder (file=%proc.exepath container=%container.name)
  priority: CRITICAL

- rule: An unknown program asks for the credentials of the server
  desc: Only our own programs need them.
  condition: evt.type = connect and fd.sip = "169.254.169.254" and not our_program
  output: Credentials requested (program=%proc.exepath container=%container.name)
  priority: WARNING

- rule: Somebody writes a scheduled task
  desc: Attackers want to come back. The build container installs packages, and is thrown away.
  condition: >
    evt.is_open_write = true and fd.name startswith /etc/cron
    and not (container.name = build and proc.exepath = /usr/bin/dpkg)
  output: Scheduled task written (file=%fd.name program=%proc.exepath container=%container.name)
  priority: WARNING
```

</details>

<!-- run -->

```bash
python check_rules.py rules.yaml my-case
```

<!-- output -->

```text
attack      A web server starts a shell: r4 gunicorn started sh
attack      A program starts from a temporary folder: r6 /tmp/.x started
attack      An unknown program asks for the credentials of the server: r7 .x connected to 169.254.169.254:80
attack      Somebody writes a scheduled task: r8 .x wrote /etc/cron.d/refresh
4 of 4 attacks found, 0 false alarm(s).
```

**3. Ask the real Falco** whether it understands the rules, if you have Docker. This only reads the file. It watches nothing on your computer.

<!-- run: docker -->

```bash
docker run --rm --network none --volume "$PWD/rules.yaml:/lab/rules.yaml:ro" --entrypoint /usr/bin/falco \
  falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e \
  --validate /lab/rules.yaml > falco.log 2>&1 && echo "Falco accepts the rules." || cat falco.log
```

<!-- output -->

```text
Falco accepts the rules.
```

**Answer in your notes:**

- How would an attacker walk around each of your rules?
- Each exception is a hole. Who may use the one for the build container?
- What should happen when a rule fires at night? Compare with your playbook from [week 12](../week-12-incident-response-and-safe-automation/README.md): what may a program do alone, and what needs a person?

## Clean up

Nothing runs in the cloud. Keep `my-case` until your report is finished. Then:

```bash
rm -r my-case my-first-case my-timeline.txt
```

To begin again, run `git restore .` in this folder.

## Evidence to keep

- Your notebook with times, and the checksum of the manifest
- The outputs of the five checkers
- Your timeline and your statements
- Your five sentences for the management
- Your notes on the questions

## Further challenges

- Sign the manifest, for example with a key from [week 7](../week-07-encryption-secrets-and-data/README.md). What does the signature prove that the checksum does not?
- Add a column `source` to the output of `timeline.py`, and draw the night as a picture with one line for each source.
- Write a rule that notices a gap: no digest for more than 70 minutes. Where does this rule have to run?
