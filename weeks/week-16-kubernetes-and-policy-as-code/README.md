# Week 16: Kubernetes, IaC scanning and policy as code

**Phase 4: DevSecOps and application security** · [Phase index](../../curriculum/phase-04-devsecops/README.md) · Projects 15 and 16, planned

Last week you built an image with few rights. This week you run it in a cluster that gives it no more than it needs. Then you write your rules as code, so that a good state stays good: once in the pipeline, and once at the door of the cluster.

## Learning objectives

By the end of the week you can:

1. Harden a workload with security settings, small rights and network rules, and prove each one.
2. Explain why a Kubernetes account that may change deployments is more powerful than it looks.
3. Scan Terraform, and name faults that the scanner cannot see.
4. Write a policy in Rego and test it with good and bad cases.
5. Write an admission policy that covers every way to start a container, and prove it in a cluster.
6. Choose where a rule belongs: in the pipeline, at the door, or in both.

## Before you start

- **Knowledge:** networks from [week 6](../week-06-network-segmentation/README.md), Terraform plans from [week 8](../week-08-terraform-baseline-and-logging/README.md), and images from [week 15](../week-15-dast-and-containers/README.md)
- **Tools:** Python 3.12, Conftest, Checkov and Terraform, and for parts 3 and 4 Docker, kind and kubectl. The [lab guide](lab-guide.md#setup) lists the versions.
- **Accounts:** none
- **Cost:** nothing. Allow about 3 GB of disk space and 4 GB of free memory for the cluster.

## Schedule

Plan for 13 to 15 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) section 1, then [lab](lab-guide.md) part 1: a gate for manifests | 2.5 h |
| 2 | Theory section 2, then lab part 2: a gate for Terraform | 2 h |
| 3 | Theory sections 3 and 4, then lab part 3: harden the booking system | 3 h |
| 4 | Theory section 5, then lab part 4: a gate at the door | 1.5 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] Your Rego policy ends all 15 cases well
- [ ] You can name three faults in Terraform that the scanner missed, and why
- [ ] `check_cluster.py` reports 12 of 12 checks, if your computer can run Docker
- [ ] Your admission policy ends all 9 cases well, if your computer can run Docker
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
