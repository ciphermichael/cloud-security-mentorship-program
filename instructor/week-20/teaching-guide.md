# Teaching guide: week 20, forensics, threat intelligence and workload protection

For the mentor. The learner material is in [week 20](../../weeks/week-20-forensics-and-threat-intelligence/README.md).

## What learners should leave with

They say how sure they are, and which evidence is missing. They never read silence as "nothing happened". If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself, with a notebook.
- Print the correct timeline of the lab on paper, and cut it into lines.
- Learners finish theory sections 1 to 3 and lab part 1.
- Some learners have lived through a real incident. Tell them that nobody has to talk about it.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Which two sources were missing, and which one was a finding? |
| 10-30 | The paper timeline, described below |
| 30-50 | Court, described below |
| 50-60 | Clean, unknown or no match? Five quick examples |
| 60-75 | Pairs attack each other's runtime rules |
| 75-90 | One question from the management, described below |

## Activity: the paper timeline

Give each group the lines with the times **as each clock showed them**. They lay the night on the table. After five minutes, give them `clocks.json`. Ask which story they had told before, and who was blamed in it. In most groups it is R. Lind.

## Activity: court

One learner defends a statement, one attacks it, and the others are the court. Good attacks are, "Is this not only a copy?", "Who could change this file?" and "What did the clock say?" Use S2, S5 and S9.

## Activity: one question

You are the managing director and ask only, "Is it over?" Each learner answers in 30 seconds. Stop everybody who begins with technology.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They call everything confirmed | Ask for the second source, and where it gets its data |
| They call everything open | Ask what they would bet a week's pay on |
| They trust the checksum too much | Ask who had access before it was calculated |
| They mix up the sign of the clock error | Use a wrist watch that is five minutes slow |
| They look for the name of the attacker | Ask what the company would do differently |
| Their rules only know this one attack | Rename the attacker's program, and run the rules again |

## Discussion questions

- When would you destroy evidence to protect people?
- Who should be allowed to read the case?
- Is a feed that is often wrong better than none?

There is no single right answer. Look for reasoning about harm, evidence and trust.

## Marking

- Look for the changed file in the case and the changed hour in the trail. Both must have a consequence, and not only a mention.
- Read the first five sentences of the report aloud. Is it clear that it is **not** over?
- A learner may choose another status and defend it well. The checker knows one answer, and you know the learner.
- The strongest work names what would prove the own story wrong.
- Always hold the short discussion in the [rubric](../../weeks/week-20-forensics-and-threat-intelligence/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to change the lab evidence so that another person cannot see it with `digests.py`. What rights do they need?
- Ask them to write the handover of the case to an outside expert, with all signatures.

## Support for learners who are behind

Give them the finished `collect.py` and `timeline.py`, and let them work on the statements. The judgement matters more than the code this week.
