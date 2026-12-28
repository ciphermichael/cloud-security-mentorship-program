# Week 17: CSPM and compliance

**Phase 5: Advanced security and architecture** · [Phase index](../../curriculum/phase-05-advanced-security/README.md) · Projects 05 and 17, planned

A manager asks, "Are we secure?" A tool answers, "100%." This week you learn to ask, "100% of what?" You repair a tool that turns missing evidence into good news, and you build an evidence pack that another person can check without you.

## Learning objectives

By the end of the week you can:

1. Measure the state of cloud accounts without hiding what you could not see.
2. Explain why a score needs a coverage beside it, and how a score can improve although nothing got better.
3. Map a technical control to CIS, ISO/IEC 27001:2022, NIST CSF 2.0 and PCI DSS 4.0.1, and say what the mapping does not prove.
4. Collect evidence that another person can repeat.
5. Decide on exceptions with an owner, an approver and an end.

## Before you start

- **Knowledge:** IAM from [week 5](../week-05-identity-and-access/README.md), logging from [week 8](../week-08-terraform-baseline-and-logging/README.md), and decisions with an end date from [week 14](../week-14-sast-sca-secrets-and-sbom/README.md)
- **Tools:** Python 3.12
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 11 to 13 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: the tool that says 100% | 1.5 h |
| 2 | Lab part 2: repair it | 3 h |
| 3 | Theory section 3, then lab part 3: map the controls | 1.5 h |
| 4 | Theory section 4 | 0.5 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] `check_assess.py` reports 14 of 14 checks for your tool
- [ ] You can explain why the score fell from 100% to 50% although nothing changed in the accounts
- [ ] `check_mapping.py` reports 20 of 20, or you can defend your other choice
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
