# Week 11: Threat hunting and ATT&CK

**Phase 3: Detection and incident response** · [Phase index](../../curriculum/phase-03-detection-response/README.md) · Project 18, planned

Rules find what you expected. Hunting looks for what your rules missed. A hunter starts with a question about how an attacker might behave, and then searches for evidence. The hardest skill is not writing the query. It is saying honestly what an empty result means.

## Learning objectives

By the end of the week you can:

1. Turn a threat into a question that your logs could answer.
2. Check first whether the logs were there, and state the gaps.
3. Hunt with KQL across sign-ins, audit logs and AWS events.
4. Follow one clue to the next, and build a timeline.
5. Map what you saw to current ATT&CK techniques, without mapping what you did not see.
6. Report a hunt that finds nothing without claiming safety.

## Before you start

- **Knowledge:** KQL from [week 10](../week-10-siem-and-kql/README.md)
- **Tools:** Git and Python 3.12
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 11 to 13 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: one complete hunt | 2 h |
| 2 | Theory section 3, then lab part 2: five hunts | 3.5 h |
| 3 | Theory section 4, then lab part 3: timeline and techniques | 2 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] `hunt.py .` reports 6 of 6 hunts complete, with your own words in the notes
- [ ] You can explain the difference between "nothing found" and "not assessed"
- [ ] You have a timeline that begins on 7 December and shows its gaps
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
