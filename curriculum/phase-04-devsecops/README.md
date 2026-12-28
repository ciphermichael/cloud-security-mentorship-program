# Phase 4: DevSecOps and application security

Weeks 13-16. Learners build security into how software is delivered.

- **Outcome:** Design a pipeline whose security gates stop real problems.
- **Builds on:** Phases 1 and 2. Phase 3 is useful but not required.

## Week 13: Secure SDLC and CI/CD

**Status:** planned · **Project:** 11

Learners will be able to:

- Threat model a pipeline
- Pin actions, limit tokens and use OIDC
- Compare GitHub Actions with GitLab CI

**Assessed by:** a hardened workflow and proof that it blocks a bad change

## Week 14: SAST, SCA, secrets and SBOM

**Status:** planned · **Project:** 12

Learners will be able to:

- Explain what each scanner can and cannot see
- Write and test a Semgrep rule
- Triage findings and create an SBOM

**Assessed by:** a pipeline with justified gates and exceptions

## Week 15: DAST and containers

**Status:** planned · **Project:** 13, 14

Learners will be able to:

- Scan a local, deliberately vulnerable application
- Build a minimal non-root image
- Sign an image and verify it before use

**Assessed by:** scan report with confirmed findings and a hardened image

## Week 16: Kubernetes, IaC scanning and policy as code

**Status:** planned · **Project:** 15, 16

Learners will be able to:

- Harden a workload with RBAC, security contexts and network policy
- Scan Terraform and explain missed issues
- Write and test an admission policy

**Assessed by:** a hardened workload and tested policies
