# Assignment: would Larkfield notice?

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** now has a trail, a log archive and one IT lead. Nobody is employed to watch alerts. The insurer asks, "If someone copied patient records tonight, when would you know?"

All the data is synthetic.

## 1. Repair the detections

The files are in `labs/week-09-monitoring/assignment`. At the start, 12 of 19 decisions are correct:

```bash
cd labs/week-09-monitoring
python match.py assignment
```

Edit the four files in `assignment/rules` until all 19 are correct.

### Constraints

- Do not edit `tests.json` or `match.py`.
- Refused attempts must raise an alert too.
- Do not make an exception for a person or a role. If you think that one is needed, explain it in your report.

Reviewers will also test your rules with events you have not seen. Think about what an attacker would do instead.

For each rule, write three lines: what it finds, what the reader should do first, and what it will miss.

## 2. Triage a night

`assignment/alerts.json` holds six alerts from Thursday 10 December, with context. Hand in:

1. A table with order, decision, reason and next step for each alert.
2. A timeline of what you think happened, with facts and assumptions in separate columns.
3. An escalation message to the IT lead of no more than 120 words. The IT lead reads it at 08:15 on a telephone.
4. A list of what you cannot know from these alerts, and which record would tell you.

## 3. Plan the monitoring

Write two pages at most for the director, who decides the budget:

1. An honest answer to the insurer's question, for today and after your plan.
2. The five questions that Larkfield must be able to answer after an incident. For each: the record, whether it is on today, how long to keep it, and how to limit its cost.
3. Who receives an alert at 02:30, and what happens if they do not answer. Larkfield has one IT lead who must also sleep.
4. How you would test, every month, that an alert really arrives.

## Submission

Add a folder named `week-09` to your portfolio repository, on a branch with a pull request:

```text
week-09/
├── rules/
├── match-output.txt
├── rule-notes.md
├── triage.md
└── monitoring-plan.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `match.py assignment` reports 19 of 19 with the original tests
- Every rule says what it will miss
- Connected alerts are treated as one incident
- Facts and assumptions are kept apart
- The answer to the insurer does not promise more than the logs can show
