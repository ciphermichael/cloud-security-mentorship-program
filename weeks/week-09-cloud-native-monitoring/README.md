# Week 9: Cloud-native monitoring

**Phase 3: Detection and incident response** · [Phase index](../../curriculum/phase-03-detection-response/README.md) · Project 07, planned

Prevention fails sooner or later. Then the question is whether anyone notices. Clouds record a great deal, but not everything, and an alert that nobody reads is worth nothing. This week you find out what your logs can and cannot answer, write detections that run inside AWS, and decide which alert to open first.

## Learning objectives

By the end of the week you can:

1. Say which log answers a question, whether it is on by default, and what it costs in general terms.
2. Compare AWS CloudTrail, the Azure activity log and Google Cloud audit logs.
3. Write an Amazon EventBridge rule for a CloudTrail event.
4. Test a rule with events that must raise an alert and events that must not.
5. Triage alerts by evidence and context, not only by severity.
6. Write a clear escalation message.

## Before you start

- **Knowledge:** logging from [week 8](../week-08-terraform-baseline-and-logging/README.md), and JSON from [week 3](../week-03-python-security-automation/README.md)
- **Tools:** Git and Python 3.12
- **Accounts:** none for the required work. Lab part 4 is optional and uses your own AWS account.
- **Cost:** nothing for the required work

## Schedule

Plan for 11 to 13 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: what your logs can answer | 2 h |
| 2 | Theory section 3, then lab part 2: detection rules | 3 h |
| 3 | Theory section 4, then lab part 3: triage | 2 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

Add an hour if you do lab part 4.

## You are finished when

- [ ] You can name four important questions that no log answers by default
- [ ] `match.py .` reports 18 of 18, and you can explain each change
- [ ] You have ranked seven alerts and can defend the order
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
