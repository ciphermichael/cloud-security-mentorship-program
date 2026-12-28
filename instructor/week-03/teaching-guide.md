# Teaching guide: week 3, Python for security automation

For the mentor. The learner material is in [week 3](../../weeks/week-03-python-security-automation/README.md).

## What learners should leave with

They write tools that say what they could not check, and they have seen their own tests fail. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the lab yourself, without the worked answers.
- Find out who has never programmed. They need a week with the Python tutorial first. Offer them that week without treating it as a failure.
- Ask learners to finish theory sections 1 to 3.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Show a report that says "0 problems found". Ask what they would want to know before trusting it. |
| 10-30 | Write `parse` together, starting from the tests |
| 30-50 | Give the learners events on paper and have them find the spray by hand, then describe the rule |
| 50-70 | Pairs write `find_sprays` |
| 70-85 | Demonstration: break the tests, described below |
| 85-90 | Each learner names one way to avoid the rule |

## Demonstration

1. Run the lab's tests. All pass.
2. Change `>= users` to `> users` and run them again. One fails. Ask why that test exists.
3. Remove the time window and run them again. The office test fails.
4. Now remove the check for a missing time zone. Ask which test fails, and what would happen in production without it.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They write all the code before running any of it | Set a rule: run something every five minutes |
| They wrap everything in `try` | Ask which error they expect on this exact line |
| The moving window confuses them | Use two fingers on a printed list. The right one moves on, and the left one catches up. |
| They test only the normal case | Ask, "What would make this tool lie to you?" |
| They depend on AI-written code | Welcome it, then have them explain each line and break it |

## Discussion questions

- Should a nightly pipeline stop when the tool returns code 3?
- Is a false alarm or a missed attack worse? Does the answer depend on who reads the alerts?
- When is a shell pipeline from week 1 better than a Python tool?

There is no single right answer. Look for reasoning about who depends on the result.

## Marking

- Run `acceptance.py`, then cases of your own: a key exactly at each limit, a date in the future, an empty inventory, a different order of columns and a file that is not text.
- The assignment does not define an empty inventory. Give credit for a deliberate, documented choice. "Nothing was checked" is a better answer than "everything passed".
- Break the learner's code in two places and run their own tests. This tells you more about the tests than the coverage figure does.
- Read the `except` blocks first. They show how the learner thinks about failure.
- Always hold the short discussion in the [rubric](../../weeks/week-03-python-security-automation/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to read keys from AWS with a paginator, tested with the `moto` library.
- Ask them to design a rule for slow sprays and estimate its false alarms.

## Support for learners who are behind

Let them do lab parts 1 to 3 and only `KEY-01` this week, and agree a date for the rest. They need part 1 and the four result states before week 5.
