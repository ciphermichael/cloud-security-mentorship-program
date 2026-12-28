# Teaching guide: week 5, identity and access management

For the mentor. The learner material is in [week 5](../../weeks/week-05-identity-and-access/README.md).

## What learners should leave with

They can predict whether a request will be allowed, and they distrust a clean report until they know its coverage. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Run lab parts 1 to 3 yourself. It takes about 45 minutes.
- Ask learners to finish theory sections 1 to 3.
- If you plan to show a live account, use one with no real data, and hide account IDs on screen.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "A contractor left last month. How would you prove they have no access?" Collect answers and return to them at the end. |
| 10-30 | Draw the evaluation flow. Give five requests and have learners vote on each before you explain. |
| 30-50 | Demonstration, described below |
| 50-75 | Pairs work on lab part 2 and look for the role chain |
| 75-85 | Each pair explains one combined risk in one minute |
| 85-90 | Return to the opening question |

## Demonstration

1. Run `python evaluate.py booking-api` with the starting policy.
2. Ask what the smallest change is that fixes R5. Someone usually suggests adding a deny. Do it, and show that the other wrong results remain. Then ask which approach is easier to maintain: listing what is allowed or what is not.
3. Run the assessment on the sample account. Point to the word `INCOMPLETE` before you discuss any finding.
4. Ask what a manager would think if that word were missing.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They think an SCP or boundary grants access | Draw three circles. Access is where they overlap. |
| They mix up trust and permissions policies | Use a building: the trust policy is the list at reception, and the permissions policy is which doors the badge opens |
| They miss the index ARN in R3 | Ask them to read the resource in the request aloud |
| They treat tool severity as final | Ask who can reach it, and what it combines with |
| They want to delete the old key at once | Ask what stops working at 9 a.m. |

## Discussion questions

- Is a break-glass role with full administrator access a finding? What evidence would change your mind?
- Should a security tool fail a build when it could not complete its checks?
- Your pipeline can create roles. How do you stop it from creating an administrator?

There is no single right answer. Look for reasoning about reach, impact and recovery.

## Marking

- Run the learner's policies against the original requests first, and then against requests of your own. Vary the service, region, role path and boundary, and leave a condition key out.
- Check that `requests.json` and `evaluate.py` are unchanged.
- In the access review, reward a well-argued disagreement with the tool, even if you do not share it.
- Give full marks for "not assessed" when it is explained clearly.
- Always hold the short discussion in the [rubric](../../weeks/week-05-identity-and-access/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Give stronger learners a boundary and an SCP that conflict, and ask which one denies and how they know.
- Ask them to design the detection for the role chain. This prepares them for week 9.

## Support for learners who are behind

Let them do lab part 1 and the first assignment deliverable this week, and agree a date for the rest. They need part 1 before week 8.
