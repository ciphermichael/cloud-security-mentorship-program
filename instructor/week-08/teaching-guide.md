# Teaching guide: week 8, Terraform baseline and logging

For the mentor. The learner material is in [week 8](../../weeks/week-08-terraform-baseline-and-logging/README.md).

## What learners should leave with

They read a plan before they approve it, and they know that a state file is as sensitive as a password list. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do parts 1 to 3 of the lab yourself.
- Ask learners to install Terraform and finish lab part 1. Installation problems use up the session.
- Decide whether anyone will do part 4. They need their own account, a budget alert and a time to destroy it.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "Who could delete Harbourline's production database today?" List every route. |
| 10-25 | Demonstration: the password in the state, described below |
| 25-45 | Pairs review a plan, described below |
| 45-65 | Attack the logs: one half attacks, the other half defends |
| 65-80 | Pairs break the `log-archive` module and predict the failing test |
| 80-90 | Each learner names one thing that their tests cannot prove |

## Demonstration: the password in the state

1. Show the variable marked `sensitive`. Ask who thinks that the password is now protected.
2. Apply, then open `terraform.tfstate` and search.
3. Run `terraform show`. One copy is hidden and one is not. Let learners explain it.
4. Ask who can read the state in their own team.

## Activity: the Friday plan

Use a plan of your own, not the one in the assignment. Include one change that weakens logging, one replacement and one harmless tag.

1. Give pairs three minutes to approve or refuse.
2. Ask who noticed the replacement, and what they would ask for.
3. Discuss how to refuse politely, so that the colleague asks again next time.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They think that `sensitive` encrypts | Search the state file again |
| They read "replace" as "update" | Ask where the data is between the two steps |
| They repair code by copying the error message | Ask what an attacker could do before the repair |
| They think that a plan is harmless | Ask whose code runs, and with which role |
| They trust green tests | Remove `depends_on`, as in lab part 3 |
| Their own pipeline cannot assume its role | Their repository is probably new, and its subject contains IDs |

## Discussion questions

- Should developers be able to read production state?
- When is it right to change production by hand?
- Object Lock stops you too. For which logs is that worth it?

There is no single right answer. Look for reasoning about recovery, cost and who is affected.

## Marking

- Run the public tests from a fresh copy, so that changed tests have no effect. Then run your own.
- Read the whole configuration. Check that `retention_days` controls a rule, that the trail waits for the bucket policy, and that no trust policy has a wildcard.
- In the plan review, a learner who refuses everything has not finished. Ask how the colleague can reach the goal.
- In the design, look for an honest answer about the plan role and the state.
- Nobody has deployed the baseline. If the submission says that it is "working in AWS", ask for evidence.
- Always hold the short discussion in the [rubric](../../weeks/week-08-terraform-baseline-and-logging/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to add Object Lock to the module as an option, with tests, and to explain the danger of compliance mode in a lab.
- Ask them to write a region restriction and to list which services it breaks. This is harder than it looks.

## End of phase 2

Learners now have policies, a network, data protection and a baseline, all for one company. Ask each of them to present one design decision in five minutes, with one thing they would change. Phase 3 needs the logging from this week, so make sure that everyone can say which events a trail records and which it does not.

## Support for learners who are behind

Let them do lab parts 1 and 2, the first part of the assignment and the plan review. Agree a date for the design. They need to understand CloudTrail before week 9.
