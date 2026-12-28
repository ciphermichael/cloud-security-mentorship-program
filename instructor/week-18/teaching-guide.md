# Teaching guide: week 18, Zero Trust and identity threats

For the mentor. The learner material is in [week 18](../../weeks/week-18-zero-trust-and-identity-threats/README.md).

## What learners should leave with

They deny when something is not known, and they know the innocent twin of each alarm. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself.
- Find out how privileged access works in your own organisation, and what you may tell about it.
- Ask learners to finish theory sections 1 and 2 and lab part 1 up to the first list.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-15 | The door, described below |
| 15-35 | Pairs repair the decision, and count the faults of each group |
| 35-55 | Three o'clock at night, described below |
| 55-80 | Explain the seven false alarms, one per pair |
| 80-90 | Each learner names a signal that they would not trust alone |

## Activity: the door

One learner guards a door with the rule "let nobody in who is on the list of bad people". Send in a person who is not on the list and gives no name. Then change the rule to "let in who is on the list of guests". Ask which of the two rules is in `access.py`.

## Activity: three o'clock at night

The portal is down. The administrator is awake, and the approver does not answer. Let two groups design what happens in the next ten minutes. Then let each group attack the design of the other: "I am the attacker, and I have the password of the administrator."

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They write a check for each bad case | Ask for the list of what must be true |
| They want to allow if a service is down | Agree, and ask who signs this for customer data |
| They remove a false alarm by naming the person | Ask what happens when this account is attacked |
| They change the password and stop there | Ask what a stolen session needs |
| They think a VPN is Zero Trust | Ask what a person can reach after signing in to it |

## Discussion questions

- Should a doctor be denied in an emergency because their laptop was not checked?
- May the company watch where its people sign in? What must they be told?
- Who watches the people who can change the log?

There is no single right answer. Look for reasoning about harm, evidence and privacy.

## Marking

- Run the hidden requests with the learner's program and policy, as described in the private repository.
- Read the first hour of the investigation closely. Ending the sessions comes before the password.
- The supplier's account was attacked. A report that calls the supplier the attacker has no evidence for it.
- Always hold the short discussion in the [rubric](../../weeks/week-18-zero-trust-and-identity-threats/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to keep the log of the broker so that a change is visible, with a chain of checksums. This prepares week 20.
- Ask them to write the policy of the clinic as conditions in AWS, Entra or Google Cloud, and to name what cannot be expressed.

## Support for learners who are behind

Let them do part 1 alone and parts 2 and 3 with a partner. In the assignment, give them the policy for `rota` and let them write the other two.
