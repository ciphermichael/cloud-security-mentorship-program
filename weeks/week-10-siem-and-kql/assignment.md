# Assignment: three rules for Larkfield

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** sends sign-ins, Microsoft 365 activity and AWS events to a small SIEM. The IT lead bought three rules from a consultant. "The first has never made a sound," they say, "and the other two I have started to ignore."

All the data is synthetic. It covers 20 November to 7 December, and the rules are tested on the last four days.

## 1. Repair the rules

The files are in `labs/week-10-siem/assignment`. At the start, none of the three rules is ready:

```bash
cd labs/week-10-siem
python test_rules.py assignment
```

Edit the files in `assignment/rules` until all three are ready:

- **mail-forwarding:** mail is sent to an address outside `larkfield.example`
- **dormant-account:** an account that nobody has used for two weeks signs in
- **mass-download:** one identity reads many different patient files

### Constraints

- Do not edit the data, `truth.json` or `test_rules.py`.
- Do not name the attackers' addresses or accounts in a rule.
- Do not exclude a whole person, role or address. An exception needs at least two conditions.
- The entity must stay the same column.

Reviewers will also run your rules on a different four days, with different attacks.

## 2. Write tuning notes

For each rule, half a page:

1. What the original did wrong, with numbers from the test.
2. What you changed, and why.
3. Attacks missed, false alarms and number of alerts, before and after.
4. How long an attacker has before somebody is told.
5. How an attacker could stay below your rule.
6. The ATT&CK technique, with the version, and what the first responder should do.

## 3. Design the pipeline

Write two pages at most, with one diagram, for the IT lead:

1. Which sources to send to the SIEM, which to keep in cheap storage, and which not to collect. Give a reason for each. Larkfield has 60 staff and a small budget.
2. How long you keep each, and why.
3. Who may read the workspace. It contains staff behaviour and names of patient files. What should staff be told?
4. How you would notice that a source had stopped sending.
5. Say what your tests do **not** prove about these rules.

## Submission

Add a folder named `week-10` to your portfolio repository, on a branch with a pull request:

```text
week-10/
├── rules/
├── test-output.txt
├── tuning-notes.md
└── pipeline-design.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. AI tools often invent column names and functions, so test everything. You must be able to explain every line without help.

## Acceptance criteria

- `test_rules.py assignment` reports 3 of 3 rules ready
- Every change is explained with numbers
- Every rule says what it cannot see
- Exceptions are narrow and have a reason
- The design considers the privacy of staff and patients
