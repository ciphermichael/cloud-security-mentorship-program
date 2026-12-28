# Teaching guide: week 19, threat modelling and architecture review

For the mentor. The learner material is in [week 19](../../weeks/week-19-threat-modelling-and-architecture/README.md).

## What learners should leave with

They write a threat as a sentence with a harm, and they give each control a test that can fail. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself. Write your own model before you read the answer.
- Bring paper and thick pens. The first drawing should not be on a computer.
- Ask learners to finish theory sections 1 and 2, and to read `booking/system.md`.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-20 | Draw together, described below |
| 20-45 | Six chairs, described below |
| 45-55 | Rank five threats, first alone and then together |
| 55-75 | Pairs review the design, statement by statement |
| 75-90 | Tell the team, described below |

## Activity: draw together

One learner reads the description aloud, and another draws. The rest of the group plays the team and corrects. Stop when somebody says, "But in reality ...". Write this sentence down. It is the most useful moment of the session.

## Activity: six chairs

Each learner gets one letter of STRIDE and asks only this question at every arrow. Change the letters after ten minutes. Ask at the end which letter found the most, and which one nobody liked.

## Activity: tell the team

One learner is the author of the design and has worked on it for three months. Another learner has two minutes to explain that D10 must change. The group watches for one thing: does the author still want to talk?

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They copy a list of attacks | Ask, "Who does this here, and what do they get?" |
| They draw servers and not data | Ask what moves along the arrow |
| They rank everything as high | Give them money for one repair |
| They want to repair everything | Ask what the company would stop doing for it |
| They write findings about style | Ask for the harm. If there is none, it is taste. |
| They are afraid to accept a risk | Show that accepting with a name and a reason is a decision |

## Discussion questions

- Who should be in the room when a system is modelled?
- When is a design good enough?
- Can a checklist make a review worse?

There is no single right answer. Look for reasoning about harm, evidence and people.

## Marking

- Read three threats and ask who is harmed. If the answer is "the system", they are not finished.
- Take one test from the model and imagine that you run it. Can it fail?
- The strongest work sees that D8 and D9 are about patients and not about hackers.
- A learner may report other faults than the checker. A good defence counts as much as a found fault.
- Always hold the short discussion in the [rubric](../../weeks/week-19-threat-modelling-and-architecture/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to lead a session with people who are not technical.
- Ask them to add the questions of LINDDUN to the model of the clinic.

## Support for learners who are behind

Give them the elements and flows of the answer, and let them work only on the threats. In the assignment, let them review the design first. It makes the model easier.
