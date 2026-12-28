# Assignment: the night of the 64 letters

Allow about four and a half hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** sends letters to patients. On 21 December at 23:15 UTC there was an alarm. K. Moen blocked a key three minutes later and collected the evidence the next morning. The clinic wants to tell its patients the truth, and the data protection officer needs a report today.

"It was only a few letters," says the supplier, "and we blocked the key. It is over."

All names, addresses and events are invented. The files are in `labs/week-20-forensics/assignment`:

| File | Contents |
| --- | --- |
| `case/` | The evidence with its manifest, in the format of the lab |
| `statements.csv` | Nine sentences from the first meeting |
| `intel/` | Three intelligence feeds |
| `rules.yaml` | A first rule for the runtime sensor |

The log archive team wrote down the last checksum of the digests on 22 December at 00:10 UTC:

```text
570bbd1705d2f34236725030bfc67aca630c40f5f072b24c4584709676711966
```

## 1. Check the evidence

Use your own `collect.py` and the given `digests.py`. Write `evidence.md`, at most one page:

- Is the case complete and unchanged since the collection? If not: what does this change, and what do you do about it?
- Which hours of the trail can you trust, and what may you **not** say about the others?
- What was lost, and could a better first hour have saved it?

## 2. Timeline and confidence

Your `timeline.py` from the lab must also work here, without a change for this case:

```bash
cd labs/week-20-forensics
python check_timeline.py timeline.py assignment/case
python check_statements.py assignment/statements.csv
```

All 98 times and all 9 statements must be right.

Then write a timeline of 8 to 12 lines for the report. Each line has the time in UTC, what happened, the records and the status. Keep what you see apart from what you conclude.

## 3. Intelligence and a rule

1. Ask the feeds about the two outside addresses of the attacker, at the time of their first use. For each one, write: what does the result change in your report? What must not be passed on, and to whom?
2. Repair `assignment/rules.yaml`. It must find the attack and leave the maintenance and the normal start alone:

   ```bash
   python check_rules.py assignment/rules.yaml assignment/case
   ```

3. Describe what happens when this rule fires at three in the morning: what a program may do alone, what a person must approve, and how to undo it.

## 4. Report

Write `report.md`, at most two pages, for the management and the data protection officer:

- The answer in five sentences. Answer the supplier's two claims without attacking anybody.
- What was taken: the number of letters and the size of the archive, each with its confidence
- Is it over? Name what must be done today, with an owner.
- What you do not know, and what would answer it
- Three improvements for the next time, the most useful one first

### Constraints

- Do not change the evidence, the check tools or the answers. Work on a copy if you want to try something.
- Do not write "clean", "no evidence" or "certainly" without saying what you looked at.
- Do not name a group or a person as the attacker.
- Do not give legal advice. Name the question for a lawyer instead.

## Submission

Add a folder named `week-20` to your portfolio repository, on a branch with a pull request:

```text
week-20/
├── evidence.md
├── timeline.py
├── statements.csv
├── intelligence.md
├── rules.yaml
├── report.md
└── check-output.txt
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- The problem in the case and the changed log are found, and their consequences are named
- All times and statements pass the checks
- The report gives numbers with their confidence, and it names what is still open today
- The rule finds the attack without a false alarm
- A reader who stops after the first page knows what to do
