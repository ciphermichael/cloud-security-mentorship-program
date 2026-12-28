# Week 8: Terraform baseline and logging

**Phase 2: Cloud infrastructure security** · [Phase index](../../curriculum/phase-02-cloud-security/README.md) · Project 10, planned

A secure setting that somebody clicks once can be clicked away again. Code can be reviewed, tested and repeated. But the tool that builds everything can also destroy everything, and it keeps a file full of secrets. This week you turn the controls from weeks 5 to 7 into tested code, protect the pipeline that runs it, and build logging that an attacker cannot quietly switch off.

## Learning objectives

By the end of the week you can:

1. Write a Terraform module with validated inputs and tests that need no cloud account.
2. Explain what state and plan files reveal, and protect them.
3. Review a plan, and block a deletion that nobody approved.
4. Separate the identity that plans from the identity that applies.
5. Design central logging that a workload account cannot switch off or erase.
6. Destroy what you built, and prove that it is gone.

## Before you start

- **Knowledge:** weeks [5](../week-05-identity-and-access/README.md), [6](../week-06-network-segmentation/README.md) and [7](../week-07-encryption-secrets-and-data/README.md)
- **Tools:** Git, Python 3.12, and [Terraform](https://developer.hashicorp.com/terraform/install) 1.11 or later
- **Accounts:** none for the required work. Lab part 4 is optional and uses your own AWS account.
- **Cost:** nothing for the required work

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: state | 2.5 h |
| 2 | Theory section 3, then lab part 2: plans | 2.5 h |
| 3 | Theory section 4, then lab part 3: logging | 3 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

Add an hour if you do lab part 4.

## You are finished when

- [ ] You can show where the "sensitive" password was stored
- [ ] You can explain why `gate.py` stopped a rename
- [ ] You broke the module three times and predicted which test would fail
- [ ] Your assignment passes all nine tests and meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

This is the last week of phase 2. If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
