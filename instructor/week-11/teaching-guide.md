# Teaching guide: week 11, threat hunting and ATT&CK

For the mentor. The learner material is in [week 11](../../weeks/week-11-threat-hunting-and-attack/README.md).

## What learners should leave with

They check the logs before the query, and they never turn an empty result into "we are safe". If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself. Build the timeline without the worked answer.
- Ask learners to finish theory sections 1 and 2 and lab part 1.
- Find a recent public report about an attack in the cloud. Two pages are enough.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-15 | Two empty results, described below |
| 15-30 | Turn a public report into three questions that a log could answer |
| 30-60 | Pairs complete H4 and H5, then follow Booking sync to its new address |
| 60-80 | Build one timeline together on a wall, with one card for each event |
| 80-90 | Each learner says the first sentence of their report aloud |

## Activity: two empty results

1. Show the output for H5 and H6 with the coverage lines hidden. Both say zero rows.
2. Ask, "Which of these lets you sleep?" Vote.
3. Show the coverage. Vote again.
4. Ask each pair to write one sentence to a director for H5. Read them aloud and listen for "safe", "no evidence" and "fine".

## Activity: the wall

Use one colour for what was seen, another for what is assumed, and black for the gap. Leave the black space as wide as 34 hours really are. Learners are usually surprised at how large it is.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| Questions that are too large | Ask, "Which table, which column, which days?" |
| They filter for the attacker's address at once | Ask how they would have found the first address |
| They map every step to a technique | Ask which log line shows it |
| They think that a new password ended the attack | Follow the application's sign-ins to 13 December |
| They treat a rare event as an attack | Compare with Ana's planned change on 3 December |

## Discussion questions

- How much hunting time should a small company spend, if any?
- When should you tell the affected employee that their account was used?
- Is it fair to call a missing log somebody's mistake?

There is no single right answer. Look for reasoning about harm, cost and the people involved.

## Marking

- Run the learner's hunts, and read each query for normal work that it would report.
- Read the notes before the tool's result. Copied notes from the lab do not fit this data.
- Check each technique on the ATT&CK site, not from memory.
- Search the report for "safe", "no evidence" and "not affected". Each needs a source and a period.
- The report must make clear that access may still be open.
- Always hold the short discussion in the [rubric](../../weeks/week-11-threat-hunting-and-attack/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to improve the coverage check, so that it notices a day with far fewer events than usual.
- Ask them to turn L1 into a scheduled rule and to test it with the tool from week 10.

## Support for learners who are behind

Let them do H1, H3 and H5, and in the assignment L1, L4 and the report. They need a timeline of the Harbourline attack before week 12, so give them the worked one if necessary.
