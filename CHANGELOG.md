# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There has been no release yet.

## Unreleased

### Added

- Repository audit, target architecture and progress tracker
- Onboarding documents, phase indexes, templates, and security and conduct policies
- Quality checks on every pull request
- `shared/python`, with one finding model and escaped reports
- Week 5, identity and access management, with lab, assignment and instructor guide
- Weeks 1 to 4, the foundations phase, with labs, assignments and instructor guides
- Weeks 6 to 8, which complete the cloud security phase: networks, data protection, and Terraform with logging
- Weeks 9 to 12, the detection and response phase: monitoring, SIEM rules, threat hunting, and incident response with safe automation
- A small KQL runner for the labs, and a CI check of every query with Microsoft's parser
- Weeks 13 to 16, the DevSecOps phase: pipelines, scanning and SBOMs, dynamic tests with signed images, and Kubernetes with policy as code
- Weeks 17 to 20, the advanced phase: posture and evidence, Zero Trust and identity threats, threat modelling and design review, and forensics with intelligence and runtime rules
- Container, signature and cluster steps of the lab guides that run in CI
- Tests that run the commands published in the lab guides and compare the output
- Project 02, AWS IAM security assessment, rebuilt from the old project 03

### Changed

- Weeks, projects and shared files that have not been rebuilt moved to `legacy/`
- Text files have the same line endings on every system, so that checksums of evidence also match on Windows
- The README describes the new programme and shows what is ready

### Security

- HTML and Markdown reports escape untrusted values
- GitHub Actions are pinned to commit SHAs, and Python packages to hashes
