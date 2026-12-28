# Phase 2: Cloud infrastructure security

Weeks 5-8. Learners secure the parts that every workload uses.

- **Outcome:** Deploy and secure basic cloud infrastructure, and find common design weaknesses.
- **Builds on:** Phase 1, especially JSON, Python and account structures.

## Week 5: [Identity and access management](../../weeks/week-05-identity-and-access/README.md)

**Status:** ready for review · **Project:** 02, 03

Learners will be able to:

- Explain how a request is allowed or denied
- Write and test a least-privilege policy
- Assess IAM and rank the results by risk
- Find excessive access in Azure and Google Cloud

**Assessed by:** fixed policies, access review and design decision

## Week 6: Network segmentation and private access

**Status:** planned · **Project:** 01

Learners will be able to:

- Design subnets and rules from data flows
- Compare security groups, NSGs and Google Cloud firewall rules
- Replace public paths with private endpoints, and inspect web traffic with a WAF

**Assessed by:** segmented design and an audit of a weak network

## Week 7: Encryption, secrets, storage and databases

**Status:** planned · **Project:** 04

Learners will be able to:

- Choose keys and key policies, and explain what encryption does not protect
- Find and fix exposed storage
- Store and rotate secrets without downtime

**Assessed by:** storage audit and a rotation plan with recovery steps

## Week 8: Terraform baseline and logging

**Status:** planned · **Project:** 10

Learners will be able to:

- Write reusable modules with validated inputs
- Protect state and separate plan from apply
- Deploy central logging that workloads cannot switch off

**Assessed by:** a tested baseline and proof that it was destroyed
