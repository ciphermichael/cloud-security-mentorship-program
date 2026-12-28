# Week 15: DAST and containers

**Phase 4: DevSecOps and application security** · [Phase index](../../curriculum/phase-04-devsecops/README.md) · Projects 13 and 14, planned

Last week you read code. This week you ask the running program, as an attacker would, but only on your own computer. Then you put it into an image that holds almost nothing, and you sign it, so that nobody can swap it on the way.

## Learning objectives

By the end of the week you can:

1. Say what you may scan, and stop when you may not.
2. Scan a local application, and confirm or reject each finding by hand.
3. Find an access control fault that scanners miss.
4. Repair a fault and prove that the application still works.
5. Build a small image that does not run as root and holds no secret.
6. Sign an image and check the signature before use, and explain what a signature does not prove.

## Before you start

- **Knowledge:** HTTP from [week 2](../week-02-networking-dns-http-tls/README.md), and gates from [week 13](../week-13-secure-sdlc-and-cicd/README.md)
- **Tools:** Python 3.12, and for parts 3 to 5 Docker and cosign
- **Accounts:** none
- **Cost:** nothing. Allow about 3 GB of downloads and disk space for the container parts.

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 and 2, then [lab](lab-guide.md) part 1: scan and confirm | 2.5 h |
| 2 | Lab part 2: repair | 2.5 h |
| 3 | Theory section 3, then lab part 3: a small image | 2 h |
| 4 | Theory section 4, then lab parts 4 and 5: sign, and ZAP | 1.5 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] You can say which finding was false, and which two faults the scanner missed
- [ ] `check_site.py shop` reports 13 of 13 checks
- [ ] `check_image.py` reports 6 of 6 checks, if your computer can run Docker
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
