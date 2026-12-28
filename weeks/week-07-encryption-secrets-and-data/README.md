# Week 7: Encryption, secrets, storage and databases

**Phase 2: Cloud infrastructure security** · [Phase index](../../curriculum/phase-02-cloud-security/README.md) · Project 04, planned

Attackers rarely want your servers. They want your data. "It is encrypted" is a common answer, and it often hides the real question: who can ask for it to be decrypted? This week you learn what encryption protects, how data is exposed by its settings, and how to change a secret without breaking the business.

## Learning objectives

By the end of the week you can:

1. Explain envelope encryption, and say what encryption does not protect against.
2. Write a bucket policy and a key policy that separate managing a key from using it.
3. Find exposed storage, including exposure that another control is hiding.
4. Review a database's settings and rank the problems.
5. Rotate a secret without an outage, and recover when a rotation fails half way.
6. Choose where a secret belongs, or remove the need for it.

## Before you start

- **Knowledge:** IAM policies from [week 5](../week-05-identity-and-access/README.md), and Python from [week 3](../week-03-python-security-automation/README.md)
- **Tools:** Git and Python 3.12
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: encryption | 2.5 h |
| 2 | Theory section 3, then lab part 2: a bucket and its key | 2.5 h |
| 3 | Theory section 4, then lab part 3: databases | 1.5 h |
| 4 | Theory section 5, then lab part 4: rotation | 2.5 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] You can explain why encryption did not stop the attacker in lab part 1
- [ ] `access.py storage` reports 10 of 10, and you can explain each decision
- [ ] You have ranked three databases, with evidence
- [ ] Your rotation passes all five checks
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
