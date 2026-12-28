# Assignment: hunt at Larkfield

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

A health organisation has warned clinics about a group that does the following:

> The group sends staff a link to a free tool. The tool asks for permission to read mail and files. Later the group signs in with stolen passwords at night, gives itself an administrator role, and collects patient data. Some victims noticed only after months.

**Larkfield Clinics** asks you, "Are we one of them?" You have logs from 1 to 14 December.

All the data is synthetic. Some facts you need:

- The clinics' address is `203.0.113.90`. Nobody works remotely, and the clinics are closed on Sundays.
- The IT lead approves applications. The **Rota Planner** is approved.
- The role `records-app` reads patient files through the VPC endpoint `vpce-0a1b2c3d4e5f67890`.

## 1. Four hunts

The files are in `labs/week-11-hunting/assignment`. The questions L1 to L4 are written. You add sources, technique, query, result and notes:

```bash
cd labs/week-11-hunting
python hunt.py assignment
```

## 2. A hunt of your own

Write hunt **L5**, in the same form. Base it on something that you found in L1 to L4, and follow the clue into a table that you have not used.

### Constraints

- Do not edit the data, `attack.json` or `hunt.py`.
- Keep the period from 1 to 14 December.
- A query should return only rows that you would report.
- Do not search for an address before you have shown how you found it.

## 3. Report

Write two pages at most for the IT lead and the director:

1. The answer to their question in the first two sentences, and what must be decided today.
2. A timeline in UTC, with source, technique and certainty. Give the ATT&CK version.
3. For each of the five hunts, the result in words that a director understands. Explain the gap in L4 without blaming anyone.
4. What you do not know, and what would answer it.
5. Three things to leave behind: a rule, a log source and a setting.

Do not recommend that anyone acts on accounts before the person who leads the incident agrees. Say what you would propose, and what could go wrong.

## Submission

Add a folder named `week-11` to your portfolio repository, on a branch with a pull request:

```text
week-11/
├── hunts/
├── hunt-output.txt
└── hunt-report.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. AI tools often invent technique IDs, so check each one. You must be able to explain every line without help.

## Acceptance criteria

- `hunt.py assignment` reports 5 of 5 hunts complete
- Each conclusion fits its evidence and its gaps
- The timeline separates what was seen from what is assumed
- The report does not say or suggest that patient data is safe unless the logs show it
- Technique IDs are current
