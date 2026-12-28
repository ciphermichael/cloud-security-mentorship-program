# Teaching guide: week 10, SIEM and KQL

For the mentor. The learner material is in [week 10](../../weeks/week-10-siem-and-kql/README.md).

## What learners should leave with

They can read a query aloud line by line, and they judge a rule by what it misses and what it disturbs. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do parts 1 to 3 of the lab yourself.
- Ask learners to finish theory sections 1 and 2 and lab part 1.
- The lab uses our own small KQL runner. If you plan to show the real service, try the demo environment first, because its tables change.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-15 | Learners explain a query aloud, one line each. What rows does each line pass on? |
| 15-25 | Show the table of failures by address. Vote: which line is the attack? |
| 25-55 | Pairs repair two of the three rules |
| 55-70 | Act out a late log, described below |
| 70-85 | Compare threshold tables. Each pair defends its number. |
| 85-90 | Each learner names one attack that their rule cannot see |

## Activity: the late log

You need a clock with big numbers, a "workspace" table and envelopes.

1. One learner is the rule. Every "five minutes" they may look only at envelopes dated within the last five minutes.
2. One envelope is dated 15:20, but you bring it at 15:47.
3. Ask the rule whether anything happened. Then ask the room how anyone would ever know.
4. Let them try two repairs: a longer window, and looking at the arrival date. What does each cost?

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They write the whole query at once | Run it after every line, with `take 5` at the end |
| They compare `ResultType` with a number | The runner refuses. Ask them to read the schema. |
| They raise the threshold until the test passes | Ask which attack is now hidden |
| They write the attacker's address into the rule | Ask what it finds tomorrow |
| Joins | Draw both tables on paper with three rows each |
| They trust an empty result | Ask for the newest event in the table |

## Discussion questions

- Is a rule that catches everything but alerts 50 times a day useful?
- What should employees know about the monitoring of their sign-ins?
- When would you choose a built-in service and not your own rule?

There is no single right answer. Look for reasoning about harm, cost and the people involved.

## Marking

- Run the rules on the public data, then on your own data. Try another domain that looks like the real one, a forwarding method that the test does not use, and a trusted role from an unusual place.
- Read the queries for names and addresses taken from the test.
- Check every exception. It needs at least two conditions and a reason.
- In the design, look for one sentence about staff privacy, and one about sources that go quiet.
- Nobody has run these rules in Sentinel. If the submission says so, ask for evidence.
- Always hold the short discussion in the [rubric](../../weeks/week-10-siem-and-kql/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to write the spray rule in another language, such as SPL or SQL, and to compare.
- Ask them to add an operator to the query runner, with tests taken from Microsoft's documentation.

## Support for learners who are behind

Let them do lab part 1 and one rule of their choice from part 2. In the assignment, `mail-forwarding` alone is a fair start. They need `where`, `summarize` and `join` before week 11.
