# Glossary

Short definitions of terms used across the academy.

| Term | Meaning |
| --- | --- |
| Access key | A long-lived AWS credential made of an ID and a secret. Prefer temporary credentials. |
| Admission policy | A rule that Kubernetes checks before it accepts a new or changed resource. |
| ATT&CK | MITRE's public catalogue of attacker behaviour, used to describe and compare detections. |
| Break-glass access | A powerful emergency identity, normally unused and always monitored. |
| CIS Benchmark | Agreed secure settings for a product, published by the Center for Internet Security. |
| CSPM | Cloud security posture management: checking cloud settings against rules, continuously. |
| DAST | Dynamic application security testing: testing a running application from outside. |
| Data event | A CloudTrail record of access to the data in a resource, such as reading an S3 object. Not recorded by default. |
| Dry run | A mode that shows what a tool would do without doing it. |
| False positive | An alert for something harmless. The opposite, a missed threat, is a false negative. |
| Federation | Trusting an identity from another system instead of creating a new account. |
| IaC | Infrastructure as code: defining systems in files that can be reviewed and tested. |
| KQL | Kusto Query Language, used in Microsoft Sentinel and Defender. |
| Least privilege | Giving an identity only the access it needs, for only as long as it needs it. |
| Management event | A CloudTrail record of a change to, or a read of, a resource's configuration. |
| MFA | Multi-factor authentication: proving identity in at least two different ways. |
| NSG | Network security group: Azure's rules for traffic to and from a subnet or network interface. |
| OIDC | OpenID Connect: a standard for proving identity with signed tokens. |
| PAM | Privileged access management: controlling, limiting and recording powerful access. |
| Permissions boundary | An AWS policy that sets the most an identity can do. It grants nothing. |
| Principal | The person or workload that makes a request. |
| Privilege escalation | Gaining more access than you were given. |
| RCP | Resource control policy: an AWS organisation rule that limits access to resources. |
| Role | In AWS, an identity that is assumed for a limited time. In Azure and Google Cloud, a named set of permissions. |
| SAST | Static application security testing: examining source code without running it. |
| SBOM | Software bill of materials: a list of the components in a piece of software. |
| SCA | Software composition analysis: finding known problems in third-party packages. |
| SCP | Service control policy: an AWS organisation rule that limits identities in member accounts. It grants nothing. |
| Shared responsibility | The split between what the cloud provider secures and what the customer secures. |
| SIEM | Security information and event management: a system that collects logs, searches them and raises alerts. |
| State file | Terraform's record of what it manages. It can contain secrets, so protect it. |
| Threat model | A structured look at what could go wrong, how likely it is and what to do about it. |
| Trust boundary | A place where data or control passes between parts that trust each other differently. |
| Trust policy | The AWS policy that says who may assume a role. |
| WAF | Web application firewall: a filter for web traffic. It reduces risk and does not fix the application. |
| Workload identity | An identity for software instead of a person. |
| Zero Trust | Checking every request on its own evidence, not trusting it because of its network location. |
