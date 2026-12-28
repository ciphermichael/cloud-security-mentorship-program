# Lab guide: sixty findings before the release

<!-- lab: labs/week-14-scanning -->

Harbourline wants to release a small program for season tickets tomorrow. Customers search for tickets and upload a photo. The new gate says "stopped", with more than sixty findings. The team asks you, "Which of these do we really have to repair?"

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Write and test a rule | None | Free |
| 2 | Triage, repair, decide | None | Free |
| 3 | A secret in the history | None | Free |
| 4 | An SBOM, and what it hides | None | Free |

The program in `app/` has faults on purpose. You only read and scan it, and you never have to start it. The vulnerabilities in `advisories.json` are real. They were saved on 28 December 2026 from PyPI, EPSS and the KEV catalog, so that everybody gets the same result. The commands and outputs are tested automatically on Ubuntu.

## Setup

Use the two environments from [week 13](../week-13-secure-sdlc-and-cicd/lab-guide.md#setup): `.venv` is active, and the scanners are at the end of your `PATH`. Then:

```bash
cd labs/week-14-scanning
```

Tell Semgrep not to look for a new version each time:

<!-- run -->

```bash
export SEMGREP_ENABLE_VERSION_CHECK=0
```

Semgrep needs some seconds for each run. `--metrics off` means that it sends nothing about your code.

## Part 1: write a rule

**1. Read `app/tickets.py`** without a tool, for fifteen minutes. Write down every fault that you find, with its line. You will need this list.

**2. Scan with the rule that we have,** and list the result:

<!-- run -->

```bash
semgrep scan --metrics off --quiet --config rules --json app > code.json 2>/dev/null
python -c 'import json
for r in json.load(open("code.json"))["results"]:
    print(r["check_id"], r["path"], r["start"]["line"])'
```

<!-- output -->

```text
rules.shell-true app/tickets.py 58
rules.shell-true app/tickets.py 62
```

One is dangerous and one is not. Which? Your eyes know more than this rule.

**3. Write a better rule.** `rules/sql-from-request.py` holds six examples with comments: `ruleid` must be found, and `ok` must not. Create `rules/sql-from-request.yaml` in taint mode with a source, a sink and a sanitizer. Use `rules/shell-true.yaml` as a pattern for the form.

<details>
<summary>One possible rule. Try for an hour first.</summary>

<!-- file: rules/sql-from-request.yaml -->

```yaml
rules:
  - id: sql-from-request
    mode: taint
    languages: [python]
    severity: ERROR
    message: A value from the request becomes part of the SQL text. Pass it as a parameter instead.
    metadata:
      cwe: "CWE-89"
    pattern-sources:
      - pattern: $REQUEST.query[...]
      - pattern: $REQUEST.query.get(...)
    pattern-sanitizers:
      - pattern: int(...)
    pattern-sinks:
      - patterns:
          - pattern: $DB.execute($SQL, ...)
          - focus-metavariable: $SQL
```

</details>

<!-- run -->

```bash
semgrep --test --metrics off rules 2>/dev/null | head -n 1
```

<!-- output -->

```text
2/2: ✓ All tests passed
```

**4. Scan again:**

<!-- run -->

```bash
semgrep scan --metrics off --quiet --config rules --json app > code.json 2>/dev/null
python -c 'import json
for r in json.load(open("code.json"))["results"]:
    print(r["check_id"], r["path"], r["start"]["line"])'
```

<!-- output -->

```text
rules.sql-from-request app/tickets.py 17
rules.shell-true app/tickets.py 58
rules.shell-true app/tickets.py 62
```

**5. Compare with your own list from step 1.** `sorted_tickets` builds SQL from the request too, but it is not in the result. Look at `wanted_order`, and explain why the rule is blind here. Is there anything on your list that no rule could find?

## Part 2: triage

**1. Ask the gate:**

<!-- run -->

```bash
python gate.py app --code code.json --today 2026-12-28
```

<!-- output -->

```text
62 finding(s):
    5 jinja2 3.1.2
   53 pillow 9.5.0
    1 pyyaml 5.3.1
    3 tickets.py
STOP CVE-2023-4863 (pillow 9.5.0) EPSS 0.9998 KNOWN EXPLOITED: no decision
STOP CVE-2020-14343 (pyyaml 5.3.1) EPSS 0.0624: no decision
STOP CVE-2026-112403 (pillow 9.5.0) EPSS 0.0171: no decision
STOP CVE-2023-50447 (pillow 9.5.0) EPSS 0.0169: no decision
STOP CVE-2023-44271 (pillow 9.5.0) EPSS 0.0135: no decision
STOP CVE-2026-112900 (pillow 9.5.0) EPSS 0.0130: no decision
STOP CVE-2026-112393 (pillow 9.5.0) EPSS 0.0102: no decision
STOP CVE-2024-28219 (pillow 9.5.0) EPSS 0.0100: no decision
STOP CVE-2024-34064 (jinja2 3.1.2) EPSS 0.0098: no decision
STOP CVE-2024-22195 (jinja2 3.1.2) EPSS 0.0089: no decision
... and 52 more. Use --all to see them.
The release is stopped.
```

**2. Begin at the top.** Find CVE-2023-4863 in `advisories.json`. Then find the line in `tickets.py` where a customer's file reaches Pillow. Write two sentences for the team: what could happen, and how sure are you?

**3. The team makes a proposal.** "We have tested Pillow 10.4.0. It repairs the famous one. The rest has low EPSS values, so we accept it for 90 days." Put `jinja2==3.1.6`, `pillow==10.4.0` and `pyyaml==6.0.5` into `app/requirements.txt`:

<!-- file: app/requirements.txt -->

```text
jinja2==3.1.6
pillow==10.4.0
pyyaml==6.0.5
```

<!-- run -->

```bash
python gate.py app --code code.json --today 2026-12-28 | head -n 5
```

<!-- output -->

```text
52 finding(s):
   49 pillow 10.4.0
    3 tickets.py
STOP CVE-2026-112403 (pillow 10.4.0) EPSS 0.0171: no decision
STOP CVE-2026-112900 (pillow 10.4.0) EPSS 0.0130: no decision
```

Read the summary of CVE-2026-112403, which now has the highest EPSS value. Then look at `store_photo`. In Pillow, `thumbnail()` calls `draft()` to load large JPEG files faster. Do you agree with the team?

<details>
<summary>What we would answer</summary>

No. The fault is in the JPEG decoder at a "requested draft scale". Our program accepts JPEG files from strangers and calls `thumbnail()`, so the faulty code can probably be reached. A low EPSS value does not change this. It says how often attackers are expected to use it anywhere, and not whether we are open.

Version 13.0.0 repairs all the findings for Pillow in the list. We ran the repaired program with it, and photos in JPEG and PNG still work. An hour of testing is cheaper than fifty decisions.

As a second layer, allow only the types that you need: `Image.open(..., formats=["JPEG", "PNG"])`. Then a WebP file is refused before its decoder starts.

</details>

**4. Repair the code and the versions.** Repair the search, the sorting, the printer and the photo. A column name cannot be an SQL parameter, so how do you allow only good ones?

**5. Decide about the rest** in `app/triage.json`. One entry looks like this:

```json
{
  "ids": ["shell-true@tickets.py:58"],
  "status": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "reason": "At least one full sentence.",
  "evidence": "File and function"
}
```

The `status` can also be `accepted`, with an `owner` and `expires`. The gate knows five values for `justification`. You find them at the top of `gate.py`.

<details>
<summary>One possible result. Yours will have other line numbers.</summary>

<!-- file: app/requirements.txt -->

```text
jinja2==3.1.6
pillow==13.0.0
pyyaml==6.0.5
```

<!-- file: app/tickets.py -->

```python
"""Tickets for the ferry. This code has faults on purpose. Do not copy it."""

import sqlite3
import subprocess
from io import BytesIO
from pathlib import Path

import yaml
from jinja2 import Environment, FileSystemLoader
from PIL import Image

PRINTERS = {"harbour": "harbour-1", "office": "office-2"}
ORDERS = {"day": "day", "name": "name"}
TEMPLATES = Environment(loader=FileSystemLoader("templates"), autoescape=True)


def find_ticket(request, db: sqlite3.Connection):
    name = request.query["name"]
    return db.execute("SELECT * FROM tickets WHERE name = ?", (name,)).fetchall()


def ticket_by_number(request, db: sqlite3.Connection):
    number = int(request.query["number"])
    return db.execute(f"SELECT * FROM tickets WHERE number = {number}").fetchall()


def tickets_on(request, db: sqlite3.Connection):
    day = request.query["day"]
    query = "SELECT * FROM tickets WHERE day = ?"
    return db.execute(query, (day,)).fetchall()


def sorted_tickets(request, db: sqlite3.Connection):
    # A column name cannot be a parameter, so only our own names are allowed.
    column = ORDERS[request.query["order"]]
    return db.execute(f"SELECT * FROM tickets ORDER BY {column}").fetchall()


def store_photo(request) -> bytes:
    """Customers send a photo for their season ticket. Only two types are accepted."""
    small = BytesIO()
    with Image.open(BytesIO(request.body), formats=["JPEG", "PNG"]) as image:
        image.thumbnail((200, 200))
        image.convert("RGB").save(small, "JPEG")
    return small.getvalue()


def show_ticket(ticket) -> str:
    # The templates belong to us. Customers cannot change them.
    return TEMPLATES.get_template("ticket.html").render(ticket=ticket)


def settings() -> dict:
    return yaml.safe_load(Path("settings.yml").read_text(encoding="utf-8"))


def free_space() -> str:
    return subprocess.run("df -h / | tail -1", shell=True, capture_output=True, text=True).stdout


def print_ticket(request) -> None:
    printer = PRINTERS[request.query["printer"]]
    subprocess.run(["lp", "-d", printer, "ticket.pdf"], check=True)
```

<!-- file: app/triage.json -->

```json
[
  {
    "ids": ["shell-true@tickets.py:58"],
    "status": "not_affected",
    "justification": "vulnerable_code_cannot_be_controlled_by_adversary",
    "reason": "The command is a fixed text in our code. Nothing from outside becomes part of it.",
    "evidence": "tickets.py, free_space"
  },
  {
    "ids": ["sql-from-request@tickets.py:36"],
    "status": "not_affected",
    "justification": "inline_mitigations_already_exist",
    "reason": "The request only chooses one of our own column names. Any other text stops with a KeyError.",
    "evidence": "tickets.py, ORDERS"
  }
]
```

</details>

<!-- run -->

```bash
semgrep scan --metrics off --quiet --config rules --json app > code.json 2>/dev/null
python gate.py app --code code.json --today 2026-12-28
```

<!-- output -->

```text
2 finding(s):
    2 tickets.py
The release may go on.
```

**Answer in your notes:**

- `find_ticket` was repaired, but `sorted_tickets` appears in the scan for the first time, although it is now safe. Why?
- You move `free_space` ten lines down. What happens to your decision, and is that good?
- We could have written "not affected" for PyYAML, because the program uses only `safe_load`. Why did we upgrade?

## Part 3: a secret in the history

**1. Make a mistake in an empty practice repository,** and "repair" it:

<!-- run -->

```bash
mkdir -p practice && cd practice && git init -q .
export GIT_AUTHOR_NAME=me GIT_AUTHOR_EMAIL=me@example.com GIT_COMMITTER_NAME=me GIT_COMMITTER_EMAIL=me@example.com
echo 'PASSWORD = "ferry-at-dawn"' > settings.py
git add . && git commit -q -m "Add settings"
echo 'PASSWORD = read_from_store()' > settings.py
git commit -q -a -m "Remove the password"
git log --format=%s -S"ferry-at-dawn"
git show HEAD~1:settings.py
cd ..
```

<!-- output -->

```text
Remove the password
Add settings
PASSWORD = "ferry-at-dawn"
```

The last line is the password, one commit after it was "removed".

**2. Write the plan** for the case that this was a real password and the repository was public for two days. Which step comes first, and who must know?

## Part 4: an SBOM

<!-- run -->

```bash
cyclonedx-py requirements app/requirements.txt --of JSON --output-reproducible -o sbom.json 2>/dev/null
python -c 'import json
for part in json.load(open("sbom.json"))["components"]:
    print(part["purl"])'
```

<!-- output -->

```text
pkg:pypi/jinja2@3.1.6
pkg:pypi/pillow@13.0.0
pkg:pypi/pyyaml@6.0.5
```

**1.** It is September 2023, and the news says "libwebp". Search for it in `sbom.json`. What do you find, and what does it mean?

**2.** Which question could you ask an SBOM of the finished container image that this file cannot answer?

**3. Judge us.** Check our own scanner environment. This needs a network, and your result will be different from ours:

```bash
pip-audit --require-hashes --disable-pip -r ../../requirements-scanners.lock
```

On 28 December 2026 it showed four vulnerabilities, in `opentelemetry-api` and `wcmatch`. Semgrep needs these packages in old versions, and we use an older Semgrep because newer ones do not run on Intel Macs. The scanners run only on your computer and in a CI job without secrets. Write the decision that you would accept from us, with an owner and an end date.

## Clean up

Remove the `practice` folder that you made in part 3, and `code.json` and `sbom.json`. To restore the program, run `git restore app` in the lab folder, after you have copied your work.

## Evidence to keep

- Your list of faults from reading, and the comparison with the scans
- Your rule, with its test result
- Your repaired program, your decisions and the output of the gate
- Your answers from parts 2, 3 and 4

## Further challenges

- Improve the rule so that it finds the original `sorted_tickets`. Add a test for it. Does the rule now report good code?
- The gate reads a saved list. What would you change so that it uses today's data, and what happens when the network fails?
- Write a rule for something that your own project should never do again.
