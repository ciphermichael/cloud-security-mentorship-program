# Lab guide: build a sign-in analyser

<!-- lab: labs/week-03-python -->

Harbourline's security team exports sign-in events each day and reads them by eye. Last week they missed a **password spray**, in which an attacker tries one common password against many accounts. Each account sees only one failure, so nobody is locked out and nothing looks wrong. You will build a tool that finds it.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Read events that you cannot trust | None | Free |
| 2 | Find a password spray | None | Free |
| 3 | Make it a command-line tool | None | Free |
| 4 | Fetch events from an API that has pages | None | Free |

```mermaid
flowchart LR
    F[(signins.jsonl)] --> P[parse and check<br>each line]
    A[Sign-in API] -. part 4 .-> P
    P -->|valid events| D[find sprays]
    P -->|damaged lines| W[count and report]
    D --> R[Report and exit code]
    W --> R
```

The trust boundary is on the left. Everything in the file or from the API was written by someone else, and part of it, the user name, was typed by whoever tried to sign in.

The code and outputs in this guide are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then, from the repository root:

```bash
cd labs/week-03-python
```

<!-- run -->

```bash
wc -l data/signins.jsonl
head -n 2 data/signins.jsonl
```

<!-- output -->

```text
44 data/signins.jsonl
{"time": "2026-11-30T08:05:00Z", "user": "amir", "ip": "198.51.100.7", "success": true}
{"time": "2026-11-30T08:11:50Z", "user": "beth", "ip": "198.51.100.7", "success": true}
```

Each line is a separate JSON object. This format is called JSON lines, and many cloud services export logs this way. The fields are described in the [data notes](../../labs/week-03-python/data/README.md).

## Part 1: read events that you cannot trust

**1. Write the test first.** Save this as `test_signins.py`:

<!-- file: test_signins.py -->

```python
import json

import pytest

import signins

GOOD = {
    "time": "2026-11-30T08:00:00Z",
    "user": "amir",
    "ip": "198.51.100.7",
    "success": False,
}


def test_a_valid_line():
    event = signins.parse(json.dumps(GOOD))
    assert event.user == "amir"
    assert event.success is False


@pytest.mark.parametrize(
    "line",
    [
        "",
        "{",
        "[]",
        json.dumps(GOOD | {"time": "yesterday"}),
        json.dumps(GOOD | {"time": "2026-11-30T08:00:00"}),
        json.dumps(GOOD | {"success": "false"}),
        json.dumps({"user": "amir"}),
    ],
)
def test_a_line_that_is_not_valid(line):
    with pytest.raises(ValueError, match="."):
        signins.parse(line)


def test_damaged_lines_are_counted_and_not_hidden():
    events, skipped = signins.load([json.dumps(GOOD), "{"])
    assert len(events) == 1
    assert skipped == [2]
```

Read the seven bad lines. Two are easy to miss:

- A time without a zone. You cannot compare it safely with other times.
- The text `"false"`. In Python, any text that is not empty counts as true, so a failed sign-in would be read as a success.

**2. Write `signins.py`.** Try it yourself from the tests first, and run `python -m pytest test_signins.py` until they pass. Then compare with this version, and save it, because the next steps add to it.

<details>
<summary>One way to do it</summary>

<!-- file: signins.py -->

```python
"""Find password sprays in sign-in events stored as JSON lines."""

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class SignIn:
    time: datetime
    user: str
    ip: str
    success: bool


def parse(line):
    """Turn one line into a SignIn, or raise ValueError."""
    record = json.loads(line)
    if not isinstance(record, dict):
        raise ValueError("the line is not a JSON object")
    try:
        event = SignIn(
            time=datetime.fromisoformat(record["time"]),
            user=record["user"],
            ip=record["ip"],
            success=record["success"],
        )
    except (KeyError, TypeError) as error:
        raise ValueError(f"missing or wrong field: {error}") from error
    if event.time.tzinfo is None:
        raise ValueError("the time has no time zone")
    if not isinstance(event.success, bool):
        raise ValueError("success must be true or false")
    if not isinstance(event.user, str) or not isinstance(event.ip, str):
        raise ValueError("user and ip must be text")
    return event


def load(lines):
    """Return the valid events in time order, and the numbers of the bad lines."""
    events, skipped = [], []
    for number, line in enumerate(lines, start=1):
        try:
            events.append(parse(line))
        except ValueError:
            skipped.append(number)
    return sorted(events, key=lambda event: event.time), skipped
```

</details>

<!-- run -->

```bash
python -m pytest -q test_signins.py | grep -oE '[0-9]+ (passed|failed)'
```

<!-- output -->

```text
9 passed
```

**3. Answer in your notes.** Why does `load` return the damaged line numbers instead of ignoring them? What could an attacker do if the tool stopped at the first damaged line?

<details>
<summary>Answer</summary>

If damaged lines were ignored silently, the report would look complete when it was not. If the tool stopped at the first one, an attacker who could cause one damaged line, for example with an odd user name, could switch off the detection. Carry on, but say what was skipped.

</details>

## Part 2: find a password spray

**1. Describe the attack before you code it.** A spray is *one address* that *fails* for *many different users* in a *short time*. Look for events in the sample that share some of these features but are harmless.

**2. Add these tests** to the end of `test_signins.py`. They include the harmless cases.

<!-- append: test_signins.py -->

```python
from datetime import UTC, datetime, timedelta

START = datetime(2026, 11, 30, 8, 0, tzinfo=UTC)


def fail(user, minute, ip="203.0.113.50"):
    return signins.SignIn(START + timedelta(minutes=minute), user, ip, False)


def test_many_users_in_a_short_time_is_a_spray():
    events = [fail(f"user{n}", n) for n in range(5)]
    assert list(signins.find_sprays(events)) == ["203.0.113.50"]


def test_one_user_who_forgot_a_password_is_not():
    assert not signins.find_sprays([fail("grace", n) for n in range(9)])


def test_a_shared_office_address_over_a_day_is_not():
    assert not signins.find_sprays([fail(f"user{n}", n * 60) for n in range(9)])


def test_a_later_success_from_the_same_address_is_reported():
    events = [fail(f"user{n}", n) for n in range(5)]
    success = signins.SignIn(START + timedelta(minutes=20), "user3", "203.0.113.50", True)
    assert signins.find_sprays([*events, success])["203.0.113.50"].entered == ["user3"]
```

Move the `import` line to the top of the file with the others.

**3. Write `find_sprays`.** It takes a list of events in time order and returns a dictionary from address to result. Use a limit of five users within ten minutes.

Think about the time window. If you cut the day into fixed blocks, such as 08:00 to 08:10, an attack from 08:06 to 08:14 is split and missed. Let the window move with the events instead.

<details>
<summary>One way to do it</summary>

Add this to the end of `signins.py`:

<!-- append: signins.py -->

```python
@dataclass(frozen=True)
class Spray:
    first: datetime
    users: list[str]
    entered: list[str]


def find_sprays(events, users=5, window=timedelta(minutes=10)):
    """Find addresses that failed for many users within a moving window."""
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event.ip].append(event)

    sprays = {}
    for ip, items in by_ip.items():
        failures = [event for event in items if not event.success]
        start = 0
        for end, event in enumerate(failures):
            while event.time - failures[start].time > window:
                start += 1
            if len({f.user for f in failures[start : end + 1]}) >= users:
                first = failures[start].time
                later = [e for e in items if e.time >= first]
                sprays[ip] = Spray(
                    first=first,
                    users=sorted({e.user for e in later if not e.success}),
                    entered=sorted({e.user for e in later if e.success}),
                )
                break
    return sprays
```

</details>

**4. Question the limits.** How would an attacker avoid this rule? What happens to false alarms if you lower the limit to three users?

<details>
<summary>Answer</summary>

They could go slower than ten minutes, or use a different address for each attempt. Lowering the limit finds `203.0.113.77` in the sample as well, which tried three users. That may be a small attack or a shared computer. Every threshold trades missed attacks for false alarms, so write down why you chose yours. A second rule could count users across all addresses over a day.

</details>

## Part 3: make it a command-line tool

Other people and programs will run your tool, so its messages and exit codes are part of its design.

| Exit code | Meaning |
| --- | --- |
| 0 | Every line was read and there is no spray |
| 1 | A spray was found |
| 2 | The file could not be read, or the command was wrong |
| 3 | No spray was found, but some lines were skipped |

**1. Add a `main` function** to the end of `signins.py`:

<details>
<summary>One way to do it</summary>

<!-- append: signins.py -->

```python
def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    parser.add_argument("--users", type=int, default=5, help="users needed for a spray")
    options = parser.parse_args(arguments)
    try:
        with open(options.file, encoding="utf-8", errors="replace") as file:
            events, skipped = load(file)
    except OSError as error:
        print(f"error: {error.strerror}: {options.file}", file=sys.stderr)
        return 2

    sprays = find_sprays(events, users=options.users)
    for ip, spray in sprays.items():
        # ascii() shows control characters instead of sending them to the terminal.
        print(f"SPRAY {ascii(ip)} tried {len(spray.users)} users from {spray.first:%H:%M:%S}")
        for user in spray.entered:
            print(f"  SIGNED IN as {ascii(user)}")
    print(f"{len(events)} events read, {len(skipped)} lines skipped {skipped}")
    if sprays:
        return 1
    return 3 if skipped else 0


if __name__ == "__main__":
    sys.exit(main())
```

</details>

**2. Run it on the sample.**

<!-- run -->

```bash
python signins.py data/signins.jsonl
echo "exit code $?"
python -m pytest -q test_signins.py | grep -oE '[0-9]+ (passed|failed)'
```

<!-- output -->

```text
SPRAY '203.0.113.50' tried 8 users from 13:33:20
SIGNED IN as 'femi'
42 events read, 2 lines skipped [13, 31]
exit code 1
13 passed
```

The attacker got into `femi`'s account. That is the most important line in the report.

**3. Try the errors.**

<!-- run -->

```bash
python signins.py nothing.jsonl
echo "exit code $?"
python signins.py data/signins.jsonl --users 20
echo "exit code $?"
```

<!-- output -->

```text
error: No such file or directory: nothing.jsonl
exit code 2
42 events read, 2 lines skipped [13, 31]
exit code 3
```

**4. Attack your own report.** The user name comes from whoever tries to sign in. A name can contain characters that clear the screen or change colours, which could hide a line from the analyst.

<!-- run -->

```bash
python -c 'print(ascii("femi\x1b[2K\rno problems found"))'
```

<!-- output -->

```text
'femi\x1b[2K\rno problems found'
```

Run the same command without `ascii` in your terminal and compare. This is why the tool never prints untrusted text directly.

## Part 4: fetch events from an API that has pages

Real services return results in pages. Each response holds some items and a token for the next page. A tool that reads only the first page reports "no problems" with great confidence.

Three things go wrong in practice:

| Situation | What to do |
| --- | --- |
| `429`, or a `5xx` error | Wait, then try again, a limited number of times |
| `401` or `403` | Stop. Trying again will not help. |
| The same token comes back twice | Stop. The loop would never end. |

**1. Save the code** as `pages.py`. It receives the function that makes the request, so a test can supply a false one.

<!-- file: pages.py -->

```python
"""Read every page from an API, or fail clearly."""

import time


class ApiError(Exception):
    pass


def fetch_all(get, attempts=4, sleep=time.sleep):
    """Return all items. get(token) must return (status, body)."""
    items, token, seen = [], None, set()
    while True:
        body = _get_page(get, token, attempts, sleep)
        items.extend(body["items"])
        token = body.get("next")
        if not token:
            return items
        if token in seen:
            raise ApiError("the API sent the same page token twice")
        seen.add(token)


def _get_page(get, token, attempts, sleep):
    for attempt in range(attempts):
        status, body = get(token)
        if status == 200:
            return body
        if status != 429 and status < 500:
            raise ApiError(f"the API refused the request with status {status}")
        if attempt < attempts - 1:
            sleep(2**attempt)
    raise ApiError(f"gave up after {attempts} attempts, last status {status}")
```

**2. Save the tests** as `test_pages.py`. No network is used, and nothing really waits.

<!-- file: test_pages.py -->

```python
import pytest

from pages import ApiError, fetch_all


class FakeApi:
    """Give prepared responses in order and remember what was asked."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.asked = []

    def __call__(self, token):
        self.asked.append(token)
        return self.responses.pop(0)


def page(*items, next=None):
    return 200, {"items": list(items), "next": next}


def test_all_pages_are_read():
    api = FakeApi(page(1, 2, next="b"), page(3))
    assert fetch_all(api) == [1, 2, 3]
    assert api.asked == [None, "b"]


def test_a_busy_api_is_tried_again_with_longer_waits():
    waits = []
    api = FakeApi((429, {}), (503, {}), page(1))
    assert fetch_all(api, sleep=waits.append) == [1]
    assert waits == [1, 2]


def test_it_gives_up_in_the_end():
    api = FakeApi(*[(503, {})] * 4)
    with pytest.raises(ApiError, match="gave up after 4"):
        fetch_all(api, sleep=lambda seconds: None)


def test_a_refusal_is_not_tried_again():
    api = FakeApi((403, {}))
    with pytest.raises(ApiError, match="403"):
        fetch_all(api)
    assert len(api.asked) == 1


def test_a_repeated_token_does_not_loop_for_ever():
    api = FakeApi(page(1, next="a"), page(2, next="a"))
    with pytest.raises(ApiError, match="twice"):
        fetch_all(api)
```

<!-- run -->

```bash
python -m pytest -q test_pages.py | grep -oE '[0-9]+ (passed|failed)'
```

<!-- output -->

```text
5 passed
```

**3. Prove that a test can fail.** Change `status != 429 and status < 500` to `status == 999`, and run the tests again. One should fail. Change it back. A test that never fails tells you nothing.

**4. Answer in your notes.** When the API gives up on page 7 of 10, should the tool report what it found in the first six pages? What must it say?

<details>
<summary>Answer</summary>

It can, if it says clearly that the result is incomplete and uses a different exit code. A spray found in the first six pages is still real. "No spray found" is not a conclusion that you can draw from six pages of ten.

</details>

## Clean up

Move `signins.py`, `pages.py` and their tests to your portfolio repository. Then run `git status` in the academy repository to check that nothing is left behind.

## Evidence to keep

- Your code and tests, and the test output
- The report on the sample file
- Your answers to the questions in parts 1, 2 and 4
- One test that you wrote yourself

## Further challenges

- Add a `--format json` option, so that another program can read the result.
- Add a second rule for slow sprays: many users in a day, from many addresses.
- Write a small `get` function with Python's `urllib.request`, with a timeout, and use it against a local server that you write.
