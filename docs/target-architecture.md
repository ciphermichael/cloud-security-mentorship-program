# Target architecture

This is the proposed design for the **Cloud Security Engineering Academy by CipherFort Security** (*Learn. Build. Secure. Engineer.*). It is for the repository owner, who approves it, and for contributors who will build it. It responds to the findings in [repository-audit.md](repository-audit.md).

**Status: approved on 28 December 2026.** Stages 2-3 are built and awaiting review. See [rebuild-progress.md](rebuild-progress.md) for what exists today.

## Design rules

1. **One home for each kind of content.** Learner material, runnable labs, projects and instructor notes never repeat each other.
2. **One implementation per project.** Documents and tests are derived from the code.
3. **Nothing is called working until CI has run it.**
4. **Tools fail closed.** Missing evidence is reported as "not assessed", never as a pass.
5. **Learners need no previous cloud experience,** and use a local route wherever a lab allows it.

## Repository structure

```text
.
├── README.md, CONTRIBUTING.md, SECURITY.md, CODE_OF_CONDUCT.md, CHANGELOG.md, LICENSE
├── .github/            root CI, issue forms and pull request template
├── docs/               onboarding, assessment, portfolio, certification, glossary, audit
├── curriculum/         phase-01 to phase-06, one short index each
├── weeks/              week-XX-topic/, all learner material
├── labs/               runnable lab assets, linked from each week's lab guide
├── projects/           portfolio projects 01-19
├── capstone/           portfolio project 20
├── shared/
│   ├── python/         one installable package
│   └── detection-queries/
├── instructor/         teaching guides (public)
├── templates/          week, lab, project and report templates
├── scripts/            validation used by CI
└── legacy/             old material waiting to be rebuilt, removed before release
```

`legacy/` was added during the rebuild so that old and new numbering cannot be confused. The old detection queries wait there too, and move to `shared/detection-queries/` once corrected.

Assignment solutions go in a separate **private** repository, created in Stage 4. Teaching guides and knowledge-check explanations stay public.

```mermaid
flowchart LR
    C[curriculum: phase index] --> W[weeks: learner material]
    W --> L[labs: runnable assets]
    W --> P[projects 01-19]
    P --> K[capstone: project 20]
    S[shared/python] --> L
    S --> P
    S --> K
    I[instructor: teaching guides] -.supports.-> W
    X[private solutions repository] -.supports.-> I
```

### Files in every week

| File | Purpose |
| --- | --- |
| `README.md` | Outcomes, schedule, prerequisites and links |
| `theory.md` | Concepts, diagrams and worked examples |
| `lab-guide.md` | Business context, permissions, cost, steps, expected output, validation and cleanup |
| `assignment.md` | Brief and submission requirements, without the solution |
| `assessment-rubric.md` | Marking criteria and pass standard |
| `knowledge-check.md` | Questions with explained answers |
| `troubleshooting.md` | Failures seen in testing, with fixes |
| `resources.md` | Dated primary sources |

## Weeks

| Phase | Week | Topic | Project |
| --- | --- | --- | --- |
| 1 Foundations | 1 | Linux, Git and lab setup | - |
| | 2 | Networking, DNS, HTTP and TLS | - |
| | 3 | Python for security automation | 09 |
| | 4 | Cloud models, shared responsibility and account structures | - |
| 2 Cloud infrastructure security | 5 | IAM across AWS, Entra ID and GCP | 02, 03 |
| | 6 | Network segmentation and private access | 01 |
| | 7 | Encryption, secrets, storage and databases | 04 |
| | 8 | Terraform baseline and logging | 10 |
| 3 Detection and response | 9 | Cloud-native monitoring | 07 |
| | 10 | SIEM and KQL | 06 |
| | 11 | Threat hunting and ATT&CK | 18 |
| | 12 | Incident response and safe automation | 08 |
| 4 DevSecOps and application security | 13 | Secure SDLC and CI/CD | 11 |
| | 14 | SAST, SCA, secrets and SBOM | 12 |
| | 15 | DAST and containers | 13, 14 |
| | 16 | Kubernetes, IaC scanning and policy as code | 15, 16 |
| 5 Advanced security and architecture | 17 | CSPM and compliance | 05, 17 |
| | 18 | Zero Trust, PAM and identity threats | - |
| | 19 | Threat modelling and architecture review | 19 |
| | 20 | Forensics, threat intelligence and workload protection | - |
| 6 Capstone | 21 | Design and threat model | 20 |
| | 22 | Infrastructure, IAM and logging | 20 |
| | 23 | Detection, DevSecOps and response | 20 |
| | 24 | Compliance evidence, testing and presentation | 20 |

Weeks without a project are assessed through their lab and assignment.

### Where current weeks go

| Current week | Destination |
| --- | --- |
| 1 VPC and security groups | Week 6, with networking basics in week 2 |
| 2 S3 security | Week 7 |
| 3 IAM fundamentals | Week 5 |
| 4 CloudTrail and logging | Weeks 8 and 9 |
| 5 IAM privilege escalation | Week 5 (theory) and week 9 (detection) |
| 6 Azure AD and Sentinel | Week 5 (Entra ID) and week 10 (Sentinel) |
| 7 GitHub supply chain | Week 13 |
| 8 Identity review | Weeks 5 and 18 |
| 9 Incident response and SOAR | Week 12 |
| 10 Compliance | Week 17 |
| 11 Containers and Docker | Week 15 |
| 12 Kubernetes | Week 16 |
| 13 DevSecOps CI/CD | Weeks 13 and 14 |
| 14 Infrastructure as code | Weeks 8 and 16 |
| 15 CSPM | Week 17 |
| 16 UEBA | Weeks 11 and 18 |
| 17 Zero Trust | Week 18 |
| 18 Forensics | Week 20 |
| 19 Cyber threat intelligence | Week 20 |
| 20 Career preparation | `docs/portfolio-guide.md` and week 24 |
| 21-24 Capstone | Weeks 21-24 |

Weeks 1, 3, 4 and 19 are mostly new writing, as is all GCP content.

## Projects

Files move with `git mv`, so their history is kept. The maturity column is a target. A project starts as a prototype and earns its label.

| New | Project | Source | Target maturity |
| --- | --- | --- | --- |
| 01 | Network security auditor | Current 01 | Reference |
| 02 | AWS IAM assessment | Current 03 | Reference |
| 03 | Azure RBAC assessment | New | Demonstration |
| 04 | Cloud storage auditor | Current 02 | Reference |
| 05 | Compliance scanner | Current 09 | Reference |
| 06 | Sentinel detection library | Current 06 | Demonstration |
| 07 | CloudTrail detection | Current 04 | Reference |
| 08 | Incident response automation | Current 08 | Demonstration |
| 09 | Python security assessment tool | New, on `shared/python` | Reference |
| 10 | Secure Terraform baseline | New | Reference |
| 11 | Secure GitHub Actions | Current 07 | Reference |
| 12 | SAST and SCA pipeline | Current 12 | Reference |
| 13 | DAST automation | New | Demonstration |
| 14 | Container security assessment | Current 10 | Reference |
| 15 | Kubernetes hardening | Current 11 | Demonstration |
| 16 | Policy as code | Rego from current 11, extended | Reference |
| 17 | Posture dashboard | Current 13 and 20 | Demonstration |
| 18 | Threat hunting toolkit | Current 05 and 14 | Demonstration |
| 19 | Architecture assessment | Current 19, extended | Demonstration |
| 20 | Enterprise cloud security platform | Current 15, in `capstone/` | Demonstration |

Current projects 16 (WAF), 17 (Vault) and 18 (forensics) become the labs for weeks 6, 7 and 20. The week 7 lab teaches safe rotation with a small simulation, so learners do not need to run a Vault server.

### Maturity labels

| Label | Requirement |
| --- | --- |
| Prototype | Runs locally; limits are listed |
| Demonstration | Tests pass in CI using sample data; every documented command works |
| Reference | Demonstration, plus failure cases tested, least-privilege policy and threat notes |
| Production-ready | Reference, plus evidence from a live deployment, monitoring and an operations guide |

No project is planned to reach production-ready, because that needs live deployment evidence.

## Standards

### Code

- Python 3.12, one `pyproject.toml` per project, one hash-locked set of dependencies and no `sys.path` edits
- Tests use pytest and moto 5; each check has positive, negative and error cases
- Findings use one shared schema with the states pass, fail, error and not assessed
- Third-party actions are pinned to full commit SHAs, and workflows declare least-privilege `permissions`

### Safety

Any automation that changes a system must have:

- dry-run as the default
- an explicit account, region and resource scope
- human approval before a destructive action
- an audit log
- a tested rollback or recovery procedure
- visible failure handling

Labs never use real credentials, customer data or unrestricted public exposure. DAST and offensive exercises use a supplied local target, or a system the learner owns or is authorised to test.

### Language

British English, Entra ID instead of Azure AD, and "programme". Outcomes are the learner's own measurements. Statements about vendors carry a source and a date.

## Validation

| Check | Tool | Blocks a merge |
| --- | --- | --- |
| Python lint and tests | Ruff, pytest | Yes |
| Static analysis | Bandit now; Semgrep with rule tests from project 12 | Yes, for Medium and above |
| Dependencies | pip-audit | Yes, except the labelled vulnerable app |
| Secrets | Gitleaks | Yes |
| Terraform | `fmt`, `validate`, Checkov | Yes |
| Policies | `opa test`, manifest validation | Yes, from project 16 |
| Workflows | actionlint and a SHA-pin check | Yes |
| Documents | Markdown lint, link and path checks | Yes for local links, report only for external links |
| Week structure | Script checks for eight non-empty files | Yes |
| Commands in documents | Smoke tests | Yes |
| Images, kind and ZAP | GitHub Actions runners | Yes, from weeks 15 and 16 |

Live cloud behaviour cannot be proved in CI. Labs that need an account stay marked **not live-tested** until someone runs them and records the date, region and cost.

## Assessment

| Component | Weight |
| --- | --- |
| Weekly assignments | 30% |
| Practical labs | 25% |
| Portfolio projects | 20% |
| Knowledge checks | 10% |
| Capstone | 15% |

## Differences from the original brief

| Brief | Proposal | Reason |
| --- | --- | --- |
| AZ-500 in the certification roadmap | SC-500 | [AZ-500 retired on 31 August 2026](https://learn.microsoft.com/en-us/credentials/certifications/azure-security-engineer/); [SC-500](https://learn.microsoft.com/en-us/credentials/certifications/cloud-and-ai-security-engineer-associate/) covers the same role area |
| AWS Security Specialty | Name the SCS-C03 version | It is the [current exam](https://aws.amazon.com/certification/certified-security-specialty/) |
| Sentinel labs | Use the Defender portal | [Azure portal support ends after 31 March 2027](https://learn.microsoft.com/en-us/azure/sentinel/overview) |
| Twenty projects | Nineteen in `projects/`, one in `capstone/` | Avoids keeping two copies of the capstone |

## Approved decisions

The owner approved these before Stages 2-3 began:

1. The week and project mappings above
2. Turning current projects 16, 17 and 18 into labs
3. The maturity labels, including having no production-ready project
4. The pilot: week 5 (IAM) with project 02, which will set the quality bar for the rest
