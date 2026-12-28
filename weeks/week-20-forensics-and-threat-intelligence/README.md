# Week 20: Forensics, threat intelligence and workload protection

**Phase 5: Advanced security and architecture** · [Phase index](../../curriculum/phase-05-advanced-security/README.md)

After an incident, everybody wants a simple answer. This week you learn to give an honest one. You collect evidence that others can trust, put clocks that disagree into one order, and say how sure you are. You also learn what intelligence feeds can and cannot tell you, and how to notice an attack while it happens.

## Learning objectives

By the end of the week you can:

1. Collect cloud evidence in a sensible order, with checksums, times and a chain of custody.
2. Notice logs that were changed or removed, and say what this means for your conclusions.
3. Build a timeline from sources with different clocks, and state its confidence.
4. Judge an indicator by its age, source and confidence, and never read silence as "clean".
5. Write runtime rules that find an attack and leave normal work alone.

## Before you start

- **Knowledge:** cloud logs from [week 9](../week-09-cloud-native-monitoring/README.md), incident response from [week 12](../week-12-incident-response-and-safe-automation/README.md), and containers from [week 15](../week-15-dast-and-containers/README.md)
- **Tools:** Python 3.12. Docker is optional.
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) parts 1 and 2 | 3 h |
| 2 | Theory section 3, then lab part 3: the timeline | 2.5 h |
| 3 | Theory sections 4 and 5, then lab parts 4 and 5 | 2.5 h |
| 4 | [Assignment](assignment.md) | 4.5 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] `check_collect.py` reports 11 of 11 checks
- [ ] `check_timeline.py` reports the true time of all 45 records
- [ ] `check_statements.py` reports 9 of 9 statements
- [ ] `check_intel.py` reports 21 of 21 cases, and `check_rules.py` 4 of 4 attacks without a false alarm
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
