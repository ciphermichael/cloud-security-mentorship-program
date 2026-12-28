# Teaching guide: week 12, incident response and safe automation

For the mentor. The learner material is in [week 12](../../weeks/week-12-incident-response-and-safe-automation/README.md).

## What learners should leave with

They stop for a moment before they act: what do I destroy, whom do I hurt, how do I go back? And they do not trust a script that says "contained". If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself, and break your own playbook in three ways.
- Ask learners to finish theory sections 1 and 2 and lab part 1.
- Print the six injects from the assignment, one on each sheet, if you will hold the tabletop with the group.
- Ask whether anyone has lived through a difficult incident. They may take the role of scribe or observer.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Read `respond_naive.py` in silence, and count the faults |
| 10-25 | "Contained", described below |
| 25-70 | Tabletop, described below |
| 70-85 | Short review of the tabletop, without names |
| 85-90 | Each learner names one thing that their own workplace or study group could not do today |

## Activity: contained

1. Run the drill with `--fail 2` for the unsafe playbook, and hide everything except `result: contained`.
2. Ask, "It is 02:00. Do you go back to bed?" Vote.
3. Show the account and the missing snapshot.
4. Ask each pair to write the message that the playbook should have sent.

## Activity: the tabletop

- Give out the four roles. Change them after the third inject.
- Read each inject aloud and allow seven minutes. Stop on time, even without a decision, and write "no decision" in the log.
- After inject 3, ask how they would speak to the colleague. After inject 5, ask who has the authority to change the plan.
- Do not correct technical errors during the exercise. Note them for the review.

If learners worked through the injects at home, use the time to compare their logs.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They write the change first and the checks later | Let them make the dry run pass before anything else |
| The approval check has holes | Ask, "Could I use yesterday's approval for another server?" |
| Rollback works only after a complete run | Use `--fail` with each number |
| They catch every error "to be safe" | Ask who hears about the error now |
| They want to delete things | Ask what the investigator needs tomorrow |
| Decisions without a person | Ask, "Who can say yes to that?" |

## Discussion questions

- Should a playbook ever isolate a production server without a person?
- When do you tell staff that an incident is happening?
- Is a paper exercise worth an hour of ten people's time?

There is no single right answer. Look for reasoning about harm, reversibility and authority.

## Marking

- Run the learner's playbook, then `drill.py identity contain.py --apply --fail N --rollback` for each N, and read the log as if you had been woken up.
- Read the code for faults that the checker cannot see. A playbook that recognises the test data does not pass.
- Compare the plan with the learner's hunt from week 11. Every door must be there.
- In inject 5 look for a clear change of plan: contain `finance` now, because harm is happening, and bring the rest forward.
- In inject 6 look for "we do not know", and for a person who decides about reporting.
- Always hold the short discussion in the [rubric](../../weeks/week-12-incident-response-and-safe-automation/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to write an unsafe playbook that passes all nine checks, and then a tenth check that finds it.
- Ask them to design the IAM role for the playbook, and to test it with the tool from week 5.

## Support for learners who are behind

Give them the worked playbook from the lab, and let them remove and restore three rules. In the assignment, let them do the tabletop with a partner first. The playbook is much easier when the lab version is understood.

## End of phase 3

Before phase 4, check that each learner can read a query, explain a gap in the logs and defend one decision from their incident record.
