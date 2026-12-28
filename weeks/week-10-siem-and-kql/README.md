# Week 10: SIEM and KQL

**Phase 3: Detection and incident response** · [Phase index](../../curriculum/phase-03-detection-response/README.md) · Project 06, planned

Last week's rules looked at one event at a time. Real attacks are patterns across many events, users and systems. A SIEM collects the logs in one place so that you can ask about patterns. This week you learn its query language, turn queries into rules, and measure what those rules get wrong.

## Learning objectives

By the end of the week you can:

1. Design the path from log source to SIEM, and decide what is worth sending.
2. Investigate events with KQL.
3. Turn a query into a scheduled rule with a suitable period and threshold.
4. Measure missed attacks and false alarms, and tune a rule with evidence.
5. Find and repair a rule that is silent because logs arrive late.
6. Map a rule to a current ATT&CK technique.

## Before you start

- **Knowledge:** [week 9](../week-09-cloud-native-monitoring/README.md)
- **Tools:** Git and Python 3.12
- **Accounts:** none for the required work. Lab part 4 is optional and uses Microsoft's free demo environment.
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: first queries | 3 h |
| 2 | Theory section 3, then lab part 2: three rules | 3 h |
| 3 | Theory section 4, then lab part 3: tuning | 1.5 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] You found whose password the attacker already knows, using queries
- [ ] `test_rules.py .` reports 3 of 3 rules ready, and you can explain each change
- [ ] You can say what a higher threshold costs, with numbers
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
