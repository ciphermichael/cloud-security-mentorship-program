# Cloud Security Engineering Academy

**By CipherFort Security · Learn. Build. Secure. Engineer.**

A free, 24-week programme that takes you from the foundations to designing, building and defending secure cloud systems. You learn by doing: every week ends with something you built, tested and can explain.

> **The academy is being rebuilt.** Weeks 1 to 16 and project 02 are ready to try. The other weeks are planned, and the older material in [`legacy/`](legacy/README.md) has known faults. See the [progress tracker](docs/rebuild-progress.md).

## Who it is for

- People moving into cloud security from IT support, software, networking or study
- Engineers who want structured practice in securing cloud systems
- Mentors who need material they can teach from

You need basic computer skills and 10 to 14 hours a week. You do not need cloud experience. Check the [prerequisites](docs/prerequisites.md).

## What you will be able to do

- Design secure AWS and Azure environments, and explain the Google Cloud equivalents
- Write least-privilege access policies and prove that they work
- Detect, investigate and respond to cloud incidents
- Build delivery pipelines that stop insecure changes
- Assess an environment, rank its risks and explain them to decision makers

## Start here

1. Read the [programme overview](docs/programme-overview.md).
2. Follow [getting started](docs/getting-started.md).
3. Begin [week 1: Linux, Git and lab setup](weeks/week-01-linux-git-and-lab-setup/README.md), or [week 5: identity and access management](weeks/week-05-identity-and-access/README.md) if you meet its [prerequisites](docs/prerequisites.md). The required work in weeks 1 to 20 needs no cloud account.

## Curriculum

| Phase | Weeks | You learn | Status |
| --- | --- | --- | --- |
| [1. Foundations](curriculum/phase-01-foundations/README.md) | 1-4 | Linux, networking, Python, cloud models | Weeks [1](weeks/week-01-linux-git-and-lab-setup/README.md), [2](weeks/week-02-networking-dns-http-tls/README.md), [3](weeks/week-03-python-security-automation/README.md) and [4](weeks/week-04-cloud-models-and-accounts/README.md) ready |
| [2. Cloud infrastructure security](curriculum/phase-02-cloud-security/README.md) | 5-8 | Identity, networks, data protection, Terraform | Weeks [5](weeks/week-05-identity-and-access/README.md), [6](weeks/week-06-network-segmentation/README.md), [7](weeks/week-07-encryption-secrets-and-data/README.md) and [8](weeks/week-08-terraform-baseline-and-logging/README.md) ready |
| [3. Detection and response](curriculum/phase-03-detection-response/README.md) | 9-12 | Monitoring, SIEM, hunting, incidents | Weeks [9](weeks/week-09-cloud-native-monitoring/README.md), [10](weeks/week-10-siem-and-kql/README.md), [11](weeks/week-11-threat-hunting-and-attack/README.md) and [12](weeks/week-12-incident-response-and-safe-automation/README.md) ready |
| [4. DevSecOps](curriculum/phase-04-devsecops/README.md) | 13-16 | Pipelines, scanning, containers, policy as code | Weeks [13](weeks/week-13-secure-sdlc-and-cicd/README.md), [14](weeks/week-14-sast-sca-secrets-and-sbom/README.md), [15](weeks/week-15-dast-and-containers/README.md) and [16](weeks/week-16-kubernetes-and-policy-as-code/README.md) ready |
| [5. Advanced security](curriculum/phase-05-advanced-security/README.md) | 17-20 | Compliance, Zero Trust, architecture, forensics | Weeks [17](weeks/week-17-cspm-and-compliance/README.md), [18](weeks/week-18-zero-trust-and-identity-threats/README.md), [19](weeks/week-19-threat-modelling-and-architecture/README.md) and [20](weeks/week-20-forensics-and-threat-intelligence/README.md) ready for review |
| [6. Capstone](curriculum/phase-06-capstone/README.md) | 21-24 | Build and present a complete platform | Planned |

The [learning path](docs/learning-path.md) lists all 24 weeks and shows how they connect.

## Projects

You will build 20 portfolio projects, including the capstone. Each one states its [maturity](docs/target-architecture.md#maturity-labels) and its limits. The first is [project 02, the AWS IAM assessment](projects/02-aws-iam-assessment/README.md). The [portfolio guide](docs/portfolio-guide.md) lists them all.

## Assessment

| Assignments | Labs | Projects | Knowledge checks | Capstone |
| --- | --- | --- | --- | --- |
| 30% | 25% | 20% | 10% | 15% |

Copying a working configuration is not enough to pass. You must explain what you built and why. See the [assessment framework](docs/assessment-framework.md), and record your work with the [progress tracker](templates/progress-tracker.md).

## More

- **Learners:** [lab setup](docs/lab-environment-setup.md) · [certifications](docs/certification-roadmap.md) · [glossary](docs/glossary.md) · [FAQ](docs/faq.md)
- **Mentors:** [instructor guides](instructor/README.md)
- **Contributors:** [contributing](CONTRIBUTING.md) · [code of conduct](CODE_OF_CONDUCT.md) · [changelog](CHANGELOG.md)
- **Security:** [report a vulnerability](SECURITY.md)

**Test only systems that you own or have written permission to test.**

Released under the [MIT licence](LICENSE).
