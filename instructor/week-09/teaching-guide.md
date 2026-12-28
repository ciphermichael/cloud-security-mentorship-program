# Teaching guide: week 9, cloud-native monitoring

For the mentor. The learner material is in [week 9](../../weeks/week-09-cloud-native-monitoring/README.md).

## What learners should leave with

They ask "would we have seen it?" before they say that nothing happened, and they triage by context. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do parts 1 to 3 of the lab yourself. Do the triage with a clock running.
- Ask learners to finish theory sections 1 to 3 and lab part 1.
- Prepare two alerts from your own experience, with every name and number changed.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "A file was copied from storage last night. Prove it." Learners list what they would need. |
| 10-20 | Compare with `coverage.csv`. How many of their records are off by default? |
| 20-45 | Pairs repair two rules, then try to get past another pair's rule |
| 45-75 | Triage under time pressure, described below |
| 75-85 | Read three escalation messages aloud. What is the listener asked to do? |
| 85-90 | Each learner names one log they would turn on first, and why |

## Activity: triage under pressure

Use the alerts from the lab if learners have not opened the worked answer. If they have, write new ones.

1. Hand out the alerts one at a time, every two minutes, and give the context only when somebody asks for it. This is how it happens at work.
2. After four alerts, telephone the pair as an impatient manager and ask, "Is customer data safe?"
3. At the end ask who connected the two alerts about the same role, and when.

The best answer to the manager is honest: what is known, what is not, and when there will be more.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They sort by severity | Ask what the tool does not know about the company |
| They write a rule that fits only the test | Change one detail in the event and run it again |
| They remove noise with a wide exception | Ask what happens when that role is stolen |
| They believe a tag or a name in an alert | Ask who can write it |
| They wait for certainty before escalating | Ask what each hour of waiting costs |

## Discussion questions

- Who should be woken at 02:30 in a company with one IT person?
- Is a rule with 90% false alarms ever worth keeping?
- Should you tell a manager about an alert that you have not confirmed?

There is no single right answer. Look for reasoning about harm, cost and the people involved.

## Marking

- Run the original tests, then your own events. Try refused calls, other API names with the same effect, and normal reading by security tools.
- Read the "what it will miss" lines. An empty line is a fail for that rule.
- In the triage, check that the alerts from the attack are one incident, and that normal work was closed with evidence.
- Treat "no data was taken" with suspicion. Ask which record shows it.
- Always hold the short discussion in the [rubric](../../weeks/week-09-cloud-native-monitoring/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to describe the same four rules for Azure or Google Cloud, and to say which field changes.
- Ask them to design a test that proves, every month, that an alert reaches a person.

## Support for learners who are behind

Let them do lab parts 1 and 3, and two rules from part 2. Triage is the part they will use first at work. They need the idea of false positives before week 10.
