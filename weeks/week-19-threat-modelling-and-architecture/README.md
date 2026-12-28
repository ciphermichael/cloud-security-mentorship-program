# Week 19: Threat modelling and architecture review

**Phase 5: Advanced security and architecture** · [Phase index](../../curriculum/phase-05-advanced-security/README.md) · Project 19, planned

The cheapest fault is the one that nobody builds. This week you look at systems that exist only on paper. You draw them, ask what can go wrong, decide what to do about it, and tell a team about the holes in their design without making enemies.

## Learning objectives

By the end of the week you can:

1. Turn a description into a data flow diagram with trust boundaries.
2. Find threats with STRIDE, and write each one as a sentence that a manager understands.
3. Rank threats, and choose to reduce, accept, avoid or transfer each one.
4. Name a test for each control that can fail.
5. Review a design, separate real faults from matters of taste, and write findings that help.

## Before you start

- **Knowledge:** networks from [week 6](../week-06-network-segmentation/README.md), broken access from [week 15](../week-15-dast-and-containers/README.md), and decisions that fail closed from [week 18](../week-18-zero-trust-and-identity-threats/README.md)
- **Tools:** Python 3.12
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 11 to 13 hours. This week has less code and more thinking and writing.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: draw | 2 h |
| 2 | Theory section 3, then lab part 2: threats and answers | 2.5 h |
| 3 | Theory section 4, then lab part 3: review a design | 1.5 h |
| 4 | [Assignment](assignment.md) | 5 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] `check_model.py` reports 10 of 10 checks for the booking system
- [ ] A person who does not know the system can explain it with your diagram
- [ ] `check_review.py` reports that your review of the design is ready
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
