# Portfolio guide

A hiring manager may spend five minutes on your work. Two projects that run and are well explained are worth more than twenty that do not.

## The projects

| | Project | Week | Status |
| --- | --- | --- | --- |
| 01 | Network security auditor | 6 | Planned |
| 02 | [AWS IAM assessment](../projects/02-aws-iam-assessment/README.md) | 5 | Ready |
| 03 | Azure RBAC assessment | 5 | Planned |
| 04 | Cloud storage auditor | 7 | Planned |
| 05 | Compliance scanner | 17 | Planned |
| 06 | Sentinel detection library | 10 | Planned |
| 07 | CloudTrail detection | 9 | Planned |
| 08 | Incident response automation | 12 | Planned |
| 09 | Python security assessment tool | 3 | Planned |
| 10 | Secure Terraform baseline | 8 | Planned |
| 11 | Secure GitHub Actions | 13 | Planned |
| 12 | SAST and SCA pipeline | 14 | Planned |
| 13 | DAST automation | 15 | Planned |
| 14 | Container security assessment | 15 | Planned |
| 15 | Kubernetes hardening | 16 | Planned |
| 16 | Policy as code | 16 | Planned |
| 17 | Posture dashboard | 17 | Planned |
| 18 | Threat hunting toolkit | 11 | Planned |
| 19 | Architecture assessment | 19 | Planned |
| 20 | Enterprise cloud security platform | 21-24 | Planned |

## Make a project your own

The academy's version is a starting point that anyone can copy. For your portfolio, change something that matters:

- add a check and explain the risk it covers
- fix one of the limits listed in the README
- apply the project to a different scenario
- compare it with a commercial or open-source tool, and say where yours is worse

Credit the academy for what you started from, and say clearly which part is yours.

## Before you publish

- [ ] Someone else ran it from a clean clone using only your README
- [ ] Tests run automatically and pass
- [ ] The README opens with the problem, not the tools
- [ ] It includes sample output and a diagram
- [ ] Limits are stated
- [ ] There are no credentials, account IDs or employer data anywhere in the Git history

## Describe results honestly

Report only what you measured, and say how.

| Avoid | Write instead |
| --- | --- |
| "Reduced incident response from hours to minutes" | "In 10 simulated runs, evidence was collected in a median of __ seconds" |
| "Production-ready scanner" | "Tested with moto and synthetic data. Not run at scale." |
| "Prevented breaches" | "Detects the four misconfigurations below. Test cases are included." |

Interviewers often ask how a number was measured. An honest small result survives that question.

## In an interview

Prepare a two-minute answer for each project:

1. **Problem:** who had it and why it mattered
2. **Decision:** the hardest choice and what you rejected
3. **Evidence:** how you know it works
4. **Failure:** what went wrong and what you learned
5. **Next:** what you would change before using it in production

Expect to be asked to change your code while someone watches. Practise that.

## Your CV

For each project write one line: what you built, with what, and how you tested it. For example:

> Built a read-only AWS IAM assessment tool in Python with 11 checks, tested against mocked AWS services, that reports unassessed areas separately from passes.

Do not list a tool that you could not use in front of an interviewer.
