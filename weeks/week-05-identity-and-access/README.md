# Week 5: Identity and access management

**Phase 2: Cloud infrastructure security** · [Phase index](../../curriculum/phase-02-cloud-security/README.md) · [Project 02](../../projects/02-aws-iam-assessment/README.md)

In a cloud account, almost every action is an API call, and every API call is checked against an identity. If an attacker gets the right identity, firewalls and encryption may not stop them. This week you learn how AWS, Azure and Google Cloud decide who can do what, and how to find and fix access that is too wide.

## Learning objectives

By the end of the week you can:

1. Explain how AWS decides whether to allow a request, including denies, SCPs and boundaries.
2. Write a least-privilege policy and test it against expected decisions.
3. Assess an AWS account's IAM configuration and rank the results by risk.
4. Explain why a check that could not run is not a pass.
5. Find excessive access in Azure role assignments and a Google Cloud allow policy.
6. Choose between users, roles, single sign-on and workload federation, and defend the choice.

## Before you start

- **Knowledge:** JSON, basic Python, and the account structures from week 4
- **Tools:** Git and Python 3.12. The optional live lab also needs AWS CLI v2 and Terraform 1.9 or later.
- **Accounts:** none for the required work
- **Cost:** nothing for the required work

Set up your computer with the [lab environment guide](../../docs/lab-environment-setup.md).

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 to 3 | 2 h |
| 2 | [Lab](lab-guide.md) part 1: write a least-privilege policy | 1.5 h |
| 3 | Theory sections 4 to 6, then lab part 2: assess an account | 2.5 h |
| 4 | Lab part 3: review Azure and Google Cloud access | 1.5 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |
| Optional | Lab part 4: assess your own AWS account | 1 h |

## You are finished when

- [ ] `evaluate.py booking-api` reports 9 of 9 correct decisions, and you can explain each one
- [ ] You have a ranked list of findings for the sample account
- [ ] You have reviewed the Azure and Google Cloud data
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
