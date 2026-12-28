# Teaching guide: week 4, cloud models and account structures

For the mentor. The learner material is in [week 4](../../weeks/week-04-cloud-models-and-accounts/README.md).

## What learners should leave with

They know that data, identities and settings are always the customer's job, and they use separate accounts to limit damage. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Run lab parts 1 and 2 yourself, and do part 3 on paper.
- Ask learners to finish theory sections 1 to 4 and to bring their completed matrix.
- Have sticky notes or a shared whiteboard ready for the design exercise.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Tell a story: a storage bucket was public and data leaked. Ask who was responsible, and what the provider would say. |
| 10-25 | Compare matrices in pairs. Discuss only the cells where they disagree. |
| 25-45 | Give each group the Harbourline design. They mark where an attacker in the booking system can go. |
| 45-65 | Groups redesign it with one note for each account |
| 65-80 | Demonstration: inheritance, described below |
| 80-90 | Each group removes one account from its design and says what they lose |

## Demonstration

1. Run `python check_org.py harbourline --show harbourline-main`. It says that no guardrail limits the account.
2. Ask why, since the root has one. Give people time to look at the theory.
3. Draw cases B and E from lab part 3 next to each other. Have the learners vote on each before you explain.
4. Ask what happens when an AWS engineer gives a role at the top of a Google Cloud organisation, thinking that it only sets a limit.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They read "shared" as "not my problem" | Ask for the task that is theirs, as a sentence with a verb |
| They copy the organisation chart | Ask what happens to the rules when two departments merge |
| They create an account for everything | Ask who will patch, pay for and watch each one |
| They think that an SCP grants access | Compare it with a speed limit, which does not give you a car |
| They forget the logs | Ask how they would prove what the attacker did |

## Discussion questions

- A company of ten people cannot staff a separate security account. What is the best compromise?
- Should a sandbox have internet access?
- Who should be able to use the management account, and how would you know that they had?

There is no single right answer. Look for reasoning about damage, effort and evidence.

## Marking

- Run the design through `check_org.py` first. Several designs are correct, so mark the reasons and not the resemblance to another answer.
- The checker cannot judge owners and budgets. Look for owners who are all the same person, and budgets that make no sense.
- In "what an attacker could still do", expect at least one weakness that remains. A learner who finds none has not looked.
- Check that no learner gives confident legal advice about health data.
- The note to the director should neither frighten nor reassure without reason.
- Always hold the short discussion in the [rubric](../../weeks/week-04-cloud-models-and-accounts/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to write the SCP for `protect-logs` and list what it might break. They will test policies like it in week 5.
- Ask them to design the emergency access route, including how its use is noticed.

## Support for learners who are behind

Let them do lab parts 1 and 2 this week, and the first two parts of the assignment. They need the account structure before week 5.
