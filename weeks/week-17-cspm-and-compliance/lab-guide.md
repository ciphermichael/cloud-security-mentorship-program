# Lab guide: 100% of what?

<!-- lab: labs/week-17-posture -->

Harbourline has three cloud accounts: `booking`, `timetable` and `archive`. A small tool reports every Monday, "Score: 100%." The new head of security does not believe it and asks you to look.

| Part | Task | Needs | Cost |
| --- | --- | --- | --- |
| 1 | Doubt the score | Python | Free |
| 2 | Repair the tool | Python | Free |
| 3 | Map the controls to frameworks | Python | Free |

Everything runs on your own computer with saved, invented data. The commands and outputs are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-17-posture
```

## Part 1: doubt the score

**1. Run the tool** for the day of the lab:

<!-- run -->

```bash
python assess.py harbourline --today 2026-12-28
```

<!-- output -->

```text
pass          storage-not-public
pass          admins-use-mfa
pass          audit-trail
pass          databases-encrypted
pass          keys-are-new
Score: 100%, for 100% of the controls.
```

**2. Read the data yourself.** `harbourline/inventory.json` holds what exists, and `snapshot.json` what was collected. Look for at least **five** reasons not to believe the score, and write each one down with the place where you saw it.

<details>
<summary>Check your list</summary>

| What | Where |
| --- | --- |
| Nobody could look at the administrators of `archive` | `AccessDenied` |
| Nobody asked for the databases of `booking` in `eu-west-1` | It is in the inventory and not in the picture |
| The databases of `archive` were last seen in September | `collected_at` |
| The trail of `timetable` has no value for `validation` | The field is missing |
| Public storage is excused without an owner, an approver or an end | `exceptions.json` |

`keys` is empty for two accounts. This is fine: somebody looked, and there are no keys.

</details>

**3. Let a program try the tool** with small changes to a good picture:

<!-- run -->

```bash
python check_assess.py assess.py
```

<!-- output -->

```text
ok   complete and good evidence passes
ok   a fault is found
FAIL access denied is not a pass: the status is 'pass'
FAIL a region that nobody asked is not a pass: the status is 'pass'
FAIL evidence older than 30 days is not a pass: the status is 'pass'
FAIL a missing value is not a pass: the status is 'pass'
FAIL a fault counts, although something is missing: it must fail and also name the gap
FAIL nothing to check is 'not applicable': the status is 'pass'
FAIL without evidence there is no score: the score is 100
FAIL a valid exception is shown and not hidden: the status is 'pass'
FAIL an exception ends: the exception counts
FAIL an exception lasts at most 180 days: the exception counts
FAIL an exception needs an owner: the exception counts
FAIL nobody approves their own exception: the exception counts
2 of 14 checks pass.
```

The two checks that pass are the ones that everybody thinks of.

## Part 2: repair the tool

Repair the function `assess()` in `assess.py` until all 14 checks pass. Do not change the checker.

- Go through the **inventory** and look for the evidence of each place. If you go through the evidence, you cannot find what is missing.
- `scope` says whether a control needs one answer for each region or one for each account.
- Evidence older than 30 days does not count. An exception lasts at most 180 days.
- The order matters: a fault is a fault, even if something else could not be seen.
- `score` is the part of the assessed controls that pass. It is `None` if nothing was assessed. `coverage` is the part of the applicable controls that were assessed.

<details>
<summary>One possible repair. Try for two hours first.</summary>

<!-- file: assess.py -->

```python
"""Assess a saved picture of the cloud accounts.

python assess.py harbourline --today 2026-12-28
"""

import argparse
import json
from datetime import date
from pathlib import Path

MAX_AGE = 30  # days
MAX_EXCEPTION = 180


def valid(exception, today):
    """An exception needs a reason, two different people and an end that is near."""
    try:
        left = (date.fromisoformat(exception["expires"]) - today).days
    except (KeyError, ValueError):
        return False
    owner, approver = exception.get("owner"), exception.get("approved_by")
    people = owner and approver and owner != approver
    return bool(exception.get("reason") and people and 0 <= left <= MAX_EXCEPTION)


def look(control, inventory, snapshot, today):
    """Return the failed resources, the gaps, and how many resources were seen."""
    parts = {(p["source"], p["account"], p["region"]): p for p in snapshot}
    failed, gaps, seen = [], [], 0
    # Start from what exists, and not from what was collected.
    for account in inventory:
        for region in account["regions"] if control["scope"] == "region" else [None]:
            place = "/".join(filter(None, [account["account"], region]))
            part = parts.get((control["source"], account["account"], region))
            if part is None:
                gaps.append(f"{place}: nobody asked")
                continue
            if part["status"] != "ok":
                gaps.append(f"{place}: {part['status']}")
                continue
            age = (today - date.fromisoformat(part["collected_at"][:10])).days
            if age > MAX_AGE:
                gaps.append(f"{place}: {age} days old")
                continue
            for item in part["items"]:
                seen += 1
                name = f"{place}/{item['resource']}"
                missing = [key for key in control["expect"] if key not in item]
                if any(
                    key in item and item[key] != good for key, good in control["expect"].items()
                ):
                    failed.append(name)
                elif missing:
                    gaps.append(f"{name}: no value for {', '.join(missing)}")
    return failed, gaps, seen


def assess(controls, inventory, snapshot, exceptions, today):
    """Return the result of each control, the score and the coverage.

    inventory: the accounts and regions that exist
    snapshot: what was collected. "status" is "ok" or the name of an error.
    """
    excused = {(e["control"], e["resource"]) for e in exceptions if valid(e, today)}
    results = {}
    for control in controls:
        faults, gaps, seen = look(control, inventory, snapshot, today)
        accepted = [name for name in faults if (control["id"], name) in excused]
        failed = [name for name in faults if name not in accepted]
        if failed:
            status = "fail"
        elif gaps:
            status = "not assessed"
        elif accepted:
            status = "accepted"
        else:
            status = "pass" if seen else "not applicable"
        results[control["id"]] = {
            "status": status, "failed": failed, "accepted": accepted, "gaps": gaps,
        }  # fmt: skip
    states = [
        result["status"] for result in results.values() if result["status"] != "not applicable"
    ]
    assessed = [state for state in states if state != "not assessed"]
    score = round(100 * assessed.count("pass") / len(assessed)) if assessed else None
    coverage = round(100 * len(assessed) / len(states)) if states else 0
    return {"controls": results, "score": score, "coverage": coverage}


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
```

</details>

<!-- run -->

```bash
python check_assess.py assess.py | tail -n 1
python assess.py harbourline --today 2026-12-28
```

<!-- output -->

```text
14 of 14 checks pass.
fail          storage-not-public
                failed: booking/eu-west-2/web-files
not assessed  admins-use-mfa
                gaps: archive: AccessDenied
not assessed  audit-trail
                gaps: timetable/main: no value for validation
not assessed  databases-encrypted
                gaps: booking/eu-west-1: nobody asked
                gaps: archive/eu-west-2: 117 days old
pass          keys-are-new
Score: 50%, for 40% of the controls.
```

Nothing changed in the accounts, and the score fell from 100% to 50%, for 40% of the controls. **Write three sentences for the board** that explain this. Do not blame anybody, and say what happens next.

**Try to cheat your own tool.** Can you raise the score by collecting less? Remove the entry for the public storage from `snapshot.json` and run it again. What tells the reader that something is wrong? Then run `git restore harbourline`.

## Part 3: map the controls

An auditor asks which requirements these five controls support. Fill in `mapping.csv`, with one reference in each field. `references.csv` holds the choices, with a few that do not fit.

<!-- run -->

```bash
python check_mapping.py mapping.csv | tail -n 1
```

<!-- output -->

```text
0 of 20 are correct.
```

<details>
<summary>One possible mapping</summary>

<!-- file: mapping.csv -->

```csv
control,security_hub,iso_27001_2022,nist_csf_2_0,pci_dss_4_0_1
storage-not-public,S3.8,A.8.3,PR.AA-05,7.2
admins-use-mfa,IAM.5,A.8.5,PR.AA-03,8.4
audit-trail,CloudTrail.1,A.8.15,PR.PS-04,10.2
databases-encrypted,RDS.3,A.8.24,PR.DS-01,3.5
keys-are-new,IAM.3,A.5.17,PR.AA-01,8.6
```

</details>

<!-- run -->

```bash
python check_mapping.py mapping.csv
```

<!-- output -->

```text
ok   storage-not-public
ok   admins-use-mfa
ok   audit-trail
ok   databases-encrypted
ok   keys-are-new
20 of 20 are correct.
```

**Answer in your notes,** for two of the requirements: what else would you need to see before you say that it is met? For example, `audit-trail` passes. Does anybody read the logs?

## Clean up

Nothing runs in the cloud. To begin again, run `git restore .` in this folder.

## Evidence to keep

- Your list of reasons not to believe the first score
- Your repaired tool and the output of `check_assess.py`
- Your three sentences for the board
- Your mapping, and what each requirement still needs

## Further challenges

- Add a severity to each control. Write a test which proves that one more finding never improves the result.
- Prowler can report in the format OCSF. Write a small program that turns its output into `snapshot.json`. Use invented data, and never publish the findings of a real account.
- Show two pictures from two months beside each other. Which change is an improvement, and which is only a new blind spot?
