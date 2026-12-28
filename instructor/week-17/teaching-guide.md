# Teaching guide: week 17, CSPM and compliance

For the mentor. The learner material is in [week 17](../../weeks/week-17-cspm-and-compliance/README.md).

## What learners should leave with

They never turn "we do not know" into "good", and they write down what their evidence does not show. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself.
- Bring one real public report with a score, and look for its coverage.
- Ask learners to finish theory sections 1 and 2 and lab part 1.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-15 | The perfect room, described below |
| 15-30 | Collect the reasons not to believe the 100% |
| 30-55 | Pairs repair the tool, beginning with "access denied" |
| 55-70 | Raise the score without improving anything, described below |
| 70-85 | Two learners defend different references for the same control |
| 85-90 | Each learner names one limit of their evidence |

## Activity: the perfect room

Ask a learner to check, with closed eyes, whether all windows in the room are shut. They report "no open window found". Ask the group whether this is a pass. Then ask what they would need: open eyes, and a list of the windows.

## Activity: raise the score

Give each group ten minutes to find ways to raise the score of the lab without improving security. Collect them: remove an account, suppress findings, add easy controls, make the evidence disappear. Then ask which line in the report would betray each trick.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They go through the evidence and not through the inventory | Ask, "How would you notice an account that is missing?" |
| They want to report "pass with a remark" | Ask which decision a manager makes after reading "pass" |
| They believe that a framework is a list of settings | Let them read the requirement for logging aloud, and mark what no API can answer |
| They treat an exception as a repair | Ask what an attacker sees |
| They mix up people with the same name | This is why real lists have numbers |

## Discussion questions

- Should the pay of a manager depend on a security score?
- When is a sample enough?
- What do you do if a customer asks for a "yes" and the honest answer is "not assessed"?

There is no single right answer. Look for reasoning about evidence, harm and honesty.

## Marking

- Repeat one result with the learner's method, step by step. If you get another answer, the method is not complete.
- The account that was used after its owner left is the urgent point. Learners who hide it on page two have not finished.
- An accepted exception must still be visible in the letter.
- Always hold the short discussion in the [rubric](../../weeks/week-17-cspm-and-compliance/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to write the results in OSCAL, and to say who would read it.
- Ask them to design evidence for "somebody reads the alerts".

## Support for learners who are behind

Give them the first part of `look()` from the answer in the lab, which goes through the inventory. In the assignment, start with `log-retention` and `encryption`.
