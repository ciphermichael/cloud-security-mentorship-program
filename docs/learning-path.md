# Learning path

All 24 weeks, in order. Objectives and assessment for each week are in the phase pages.

| Week | Topic | Needs | Phase |
| --- | --- | --- | --- |
| 1 | [Linux, Git and lab setup](../weeks/week-01-linux-git-and-lab-setup/README.md) | - | [1](../curriculum/phase-01-foundations/README.md) |
| 2 | [Networking, DNS, HTTP and TLS](../weeks/week-02-networking-dns-http-tls/README.md) | 1 | [1](../curriculum/phase-01-foundations/README.md) |
| 3 | [Python for security automation](../weeks/week-03-python-security-automation/README.md) | 1 | [1](../curriculum/phase-01-foundations/README.md) |
| 4 | [Cloud models, shared responsibility and account structures](../weeks/week-04-cloud-models-and-accounts/README.md) | 2 | [1](../curriculum/phase-01-foundations/README.md) |
| 5 | [Identity and access management](../weeks/week-05-identity-and-access/README.md) | 3, 4 | [2](../curriculum/phase-02-cloud-security/README.md) |
| 6 | [Network segmentation and private access](../weeks/week-06-network-segmentation/README.md) | 2, 5 | [2](../curriculum/phase-02-cloud-security/README.md) |
| 7 | [Encryption, secrets, storage and databases](../weeks/week-07-encryption-secrets-and-data/README.md) | 5 | [2](../curriculum/phase-02-cloud-security/README.md) |
| 8 | [Terraform baseline and logging](../weeks/week-08-terraform-baseline-and-logging/README.md) | 5, 6, 7 | [2](../curriculum/phase-02-cloud-security/README.md) |
| 9 | Cloud-native monitoring | 8 | [3](../curriculum/phase-03-detection-response/README.md) |
| 10 | SIEM and KQL | 9 | [3](../curriculum/phase-03-detection-response/README.md) |
| 11 | Threat hunting and ATT&CK | 10 | [3](../curriculum/phase-03-detection-response/README.md) |
| 12 | Incident response and safe automation | 5, 9 | [3](../curriculum/phase-03-detection-response/README.md) |
| 13 | Secure SDLC and CI/CD | 1, 5 | [4](../curriculum/phase-04-devsecops/README.md) |
| 14 | SAST, SCA, secrets and SBOM | 13 | [4](../curriculum/phase-04-devsecops/README.md) |
| 15 | DAST and containers | 2, 14 | [4](../curriculum/phase-04-devsecops/README.md) |
| 16 | Kubernetes, IaC scanning and policy as code | 8, 15 | [4](../curriculum/phase-04-devsecops/README.md) |
| 17 | CSPM and compliance | 5-9 | [5](../curriculum/phase-05-advanced-security/README.md) |
| 18 | Zero Trust, PAM and identity threats | 5, 10 | [5](../curriculum/phase-05-advanced-security/README.md) |
| 19 | Threat modelling and architecture review | 5-8 | [5](../curriculum/phase-05-advanced-security/README.md) |
| 20 | Forensics, threat intelligence and workload protection | 12, 16 | [5](../curriculum/phase-05-advanced-security/README.md) |
| 21-24 | Capstone | All | [6](../curriculum/phase-06-capstone/README.md) |

```mermaid
flowchart LR
    F[Phase 1: foundations] --> C[Phase 2: cloud security]
    C --> D[Phase 3: detection and response]
    C --> S[Phase 4: DevSecOps]
    D --> A[Phase 5: advanced]
    S --> A
    A --> K[Phase 6: capstone]
```

Phases 3 and 4 both depend on phase 2 and not on each other. If your goal is DevSecOps, you can take phase 4 first. Everyone needs both before phase 5.

## If you have less time

| Goal | Weeks |
| --- | --- |
| Understand cloud identity | 4, 5, 18 |
| Prepare for a security operations role | 1-5, 8-12, 20 |
| Add security to a development role | 5, 7, 13-16 |

These routes teach useful skills but do not complete the programme.
