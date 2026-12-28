# Week 18: Zero Trust, privileged access and identity threats

**Phase 5: Advanced security and architecture** · [Phase index](../../curriculum/phase-05-advanced-security/README.md)

Most attackers do not break in. They sign in. This week you build a decision that says no when something is not known, a broker that gives powerful roles only for a short time, and rules that find an attacker among people who simply have a bad phone connection.

## Learning objectives

By the end of the week you can:

1. Turn "never trust, always verify" into checks that a program can test.
2. Build an access decision that denies when evidence is missing.
3. Design privileged access that somebody asks for, somebody else approves, and a clock ends.
4. Design an emergency access that works at night and cannot be used quietly.
5. Detect attacks on identities, and explain normal behaviour that looks the same.

## Before you start

- **Knowledge:** identities from [week 5](../week-05-identity-and-access/README.md), detections from [week 10](../week-10-siem-and-kql/README.md), and approval and rollback from [week 12](../week-12-incident-response-and-safe-automation/README.md)
- **Tools:** Python 3.12
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: decide | 2.5 h |
| 2 | Theory section 3, then lab part 2: rights for a short time | 2.5 h |
| 3 | Theory section 4, then lab part 3: find the attacker | 2.5 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] `check_access.py` reports 17 of 17 decisions
- [ ] `check_broker.py` reports 12 of 12 checks
- [ ] `check_detect.py` reports 5 of 5 attacks and no false alarm
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
