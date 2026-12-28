# Week 13: Secure SDLC and CI/CD

**Phase 4: DevSecOps and application security** · [Phase index](../../curriculum/phase-04-devsecops/README.md) · Project 11, planned

A pipeline can read your code, use your secrets and change production. Few people have that much power, and nobody asks the pipeline for its passport. This week you attack a pipeline, repair it, and prove that it stops a bad change.

## Learning objectives

By the end of the week you can:

1. Place security work in each step of development, and say who does it.
2. Threat model a pipeline: who can start it, what does it run, what can it reach?
3. Repair the usual faults: privileged pull requests, injected commands, moving actions, wide tokens and stored keys.
4. Give a deployment short-lived access with OIDC that no other branch can use.
5. Prove with tests that a gate stops a bad change.
6. Explain how the same risks look in GitLab CI.

## Before you start

- **Knowledge:** Git from [week 1](../week-01-linux-git-and-lab-setup/README.md), and OIDC trust from [week 5](../week-05-identity-and-access/README.md)
- **Tools:** Python 3.12 and the scanner tools. The [lab](lab-guide.md#setup) installs them.
- **Accounts:** none. An optional part uses your own GitHub repository.
- **Cost:** nothing

## Schedule

Plan for 11 to 13 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: attack a pipeline | 2.5 h |
| 2 | Theory section 3, then lab part 2: repair it | 3 h |
| 3 | Theory section 4, then lab part 3: compare the tools | 1.5 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] `simulate.py booking` reports that 9 of 9 scenarios end well
- [ ] You can explain each line of your workflow, and what happens without it
- [ ] You can name a fault that zizmor does not find
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
