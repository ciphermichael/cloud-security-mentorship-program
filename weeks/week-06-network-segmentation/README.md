# Week 6: Network segmentation and private access

**Phase 2: Cloud infrastructure security** · [Phase index](../../curriculum/phase-02-cloud-security/README.md) · Project 01, planned

Identity decides who may act. The network decides what can be reached at all. When an application is broken into, segmentation decides whether the attacker gets one server or everything. This week you design a network from the connections it needs, and you prove that nothing else works.

## Learning objectives

By the end of the week you can:

1. Turn a list of data flows into subnets, routes and rules.
2. Explain why a resource is reachable: its address, its route and its rules.
3. Find rules that are too wide, including port ranges and IPv6.
4. Predict decisions in AWS security groups, Azure network security groups and Google Cloud firewall rules.
5. Replace an internet path with a private endpoint, and limit what the endpoint reaches.
6. Use web application firewall logs to decide whether a rule is ready to block.

## Before you start

- **Knowledge:** addresses and ports from [week 2](../week-02-networking-dns-http-tls/README.md), and policies from [week 5](../week-05-identity-and-access/README.md)
- **Tools:** Git, Python 3.12 and [Terraform](https://developer.hashicorp.com/terraform/install) 1.9 or later
- **Accounts:** none for the required work
- **Cost:** nothing for the required work

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 to 3 | 2 h |
| 2 | [Lab](lab-guide.md) part 1: segment the booking network | 2 h |
| 3 | Theory section 4, then lab part 2: Azure and Google Cloud rules | 1.5 h |
| 4 | Theory section 5, then lab part 3: firewall logs | 1.5 h |
| 5 | Lab part 4: read and test the Terraform | 1.5 h |
| 6 | [Assignment](assignment.md) | 4 h |
| 7 | [Knowledge check](knowledge-check.md) and corrections | 1 h |
| Optional | Lab part 5: build it in your own AWS account | 1 h |

## You are finished when

- [ ] `reach.py booking` reports 12 of 12, and you can explain each decision
- [ ] You can say which rule decides each connection in the Azure and Google Cloud data
- [ ] You have a reasoned recommendation about the SQL injection rule
- [ ] You have broken the Terraform on purpose and seen a test catch it
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
