# Week 14: SAST, SCA, secrets and SBOM

**Phase 4: DevSecOps and application security** · [Phase index](../../curriculum/phase-04-devsecops/README.md) · Project 12, planned

Scanners are fast, tireless and often wrong. Turning them on takes an hour. The real work is deciding which of sixty findings matters today, and saying so in a way that another person can check.

## Learning objectives

By the end of the week you can:

1. Explain what each kind of scanner sees, and what it cannot see.
2. Write a Semgrep rule and test it with good and bad code.
3. Rank known vulnerabilities by real use, reachability and cost of repair.
4. Remove a secret correctly, and explain why deleting the line is not enough.
5. Create an SBOM, answer a question with it, and name what is missing from it.
6. Build a release gate with exceptions that have a reason, an owner and an end.

## Before you start

- **Knowledge:** Python from [week 3](../week-03-python-security-automation/README.md), and gates from [week 13](../week-13-secure-sdlc-and-cicd/README.md)
- **Tools:** the scanners from the [setup of week 13](../week-13-secure-sdlc-and-cicd/lab-guide.md#setup)
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: write a rule | 3 h |
| 2 | Theory section 3, then lab part 2: sixty findings | 3 h |
| 3 | Theory section 4, then lab parts 3 and 4: secrets and SBOM | 1.5 h |
| 4 | [Assignment](assignment.md) | 4 h |
| 5 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] Your rule passes its tests, and you know one fault that it misses
- [ ] The gate lets the release go on, and you can defend every decision
- [ ] You can explain why version 10.4.0 of Pillow was not enough
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
