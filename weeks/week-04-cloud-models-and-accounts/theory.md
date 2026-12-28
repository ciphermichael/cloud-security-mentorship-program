# Theory: cloud models, shared responsibility and account structures

Read sections 1 and 2 before lab part 1, sections 3 and 4 before part 2, and section 5 before part 3. Vendor facts were checked on 28 December 2026.

## 1. Service models

| Model | You get | You still run | Example |
| --- | --- | --- | --- |
| IaaS: infrastructure as a service | Virtual machines, disks, networks | The operating system and everything on it | Amazon EC2, Azure Virtual Machines, Compute Engine |
| PaaS: platform as a service | A managed place to run code or store data | Your code, data and settings | AWS Lambda, Azure App Service, Cloud Run |
| SaaS: software as a service | A finished application | Your users, data and settings | Microsoft 365, Google Workspace |

Moving from IaaS to SaaS hands work to the provider. It does not hand over accountability. If customer data leaks because of your setting, your company answers for it.

## 2. Shared responsibility

The provider secures the cloud itself. You secure what you put in it and how you set it up. This table follows [Microsoft's published matrix](https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility):

| Area | IaaS | PaaS | SaaS |
| --- | --- | --- | --- |
| Customer data, settings, identities | Customer | Customer | Customer |
| Client devices | Customer | Customer | Shared |
| Applications | Customer | Shared | Shared |
| Network controls | Customer | Shared | Provider |
| Operating system | Customer | Provider | Provider |
| Physical hosts, network, building | Provider | Provider | Provider |

Two lessons follow:

- **Data, identities and settings are yours in every column.** Most of this programme is about them.
- **"Shared" means that both sides have a task,** not that someone else is probably doing it. For each shared cell, write down which part is yours.

The provider's audit report covers its side only. AWS being certified does not make your application certified.

### An example

A booking application uses a managed database. The provider patches the database engine and replaces failed disks. Harbourline decides who can connect, whether the database can be reached from the internet, whether backups are kept, and who can read them. If the database is public with a weak password, the provider has done its job and Harbourline has not.

## 3. Why one account is not enough

An AWS account, an Azure subscription and a Google Cloud project are more than billing units. Each is a **boundary**: by default, an identity in one cannot act in another.

Put everything into one account and:

- a stolen test credential may reach production
- a mistake in a test can use up a limit that production needs
- an attacker who controls the account can delete the logs that show what they did
- you cannot tell which team is spending the money

**Blast radius** is how far the damage spreads when one thing is compromised. Separate accounts keep it small, even when a policy inside one of them is wrong.

Separation has a cost: more accounts to create, connect and watch. A company of five people does not need forty accounts. Start with a few that have a clear purpose, and automate their creation as you grow.

### The accounts most companies need

| Account | Purpose | Why it is separate |
| --- | --- | --- |
| Management | Billing, creating accounts, setting guardrails | It can control all the others |
| Log archive | Keeps logs from every account | An attacker in a workload account cannot erase them |
| Security tools | Detection and investigation | It needs to read everywhere, so few people should enter it |
| Workload, production | One system in use | Real data and customers |
| Workload, non-production | Building and testing | More people have access, and mistakes are expected |
| Sandbox | Learning and experiments | No links to anything else, and a small budget |

## 4. Guardrails and the management account

A **guardrail** is a limit set above an account that people in the account cannot remove. In AWS it is usually a **service control policy** (SCP) attached to the organisation's root, to an organisational unit (OU) or to an account.

An SCP grants nothing. It sets the maximum. You will see how it combines with permissions in week 5.

**SCPs do not limit the management account.** [AWS states](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_best-practices_mgmt-acct.html) that they do not affect users or roles in it, and recommends using it only for tasks that need it. So a workload in the management account runs in the one place where your guardrails do not work, next to the power to control everything else.

Useful first guardrails in AWS:

| Guardrail | Stops |
| --- | --- |
| Deny leaving the organisation | An attacker removing the account from your control |
| Deny changes to central logging | Hiding evidence |
| Allow only approved regions | Resources in places that nobody watches |
| Deny network links from sandboxes | A sandbox becoming a way in |

A guardrail can also stop the business. Test it on one account first, know how to remove it, and announce it.

## 5. Three providers

The idea is the same in each, but the parts behave differently.

### AWS Organizations

```mermaid
flowchart TB
    M[Management account<br>not limited by SCPs]
    R[Root] --> S[Security OU]
    R --> W[Workloads OU]
    R --> X[Sandbox OU]
    M -. manages .-> R
    S --> L[Log archive]
    S --> T[Security tools]
    W --> P[Booking production]
    W --> N[Booking test]
    X --> E[Sandbox 1]
    P -. logs .-> L
    N -. logs .-> L
```

- **Components:** one management account, OUs that group accounts by the rules they need, and accounts that hold resources.
- **Trust boundaries:** the edge of each account, and the edge of the organisation.
- **Data flow:** logs move one way, into the archive. Workload accounts can add but not change or delete.
- **Controls:** SCPs on OUs, few people in the management account, and MFA everywhere.
- **Failure:** if the management account is lost to an attacker, the whole organisation is at risk. Protect it best and use it least.

AWS [recommends](https://docs.aws.amazon.com/whitepapers/latest/organizing-your-aws-environment/recommended-ous-and-accounts.html) starting with Security and Infrastructure OUs, then adding others such as Workloads and Sandbox when you need them.

### Microsoft Azure

```mermaid
flowchart TB
    Tn[Entra tenant<br>identities] --- RG[Tenant root group]
    RG --> H[Harbourline]
    H --> PL[Platform]
    H --> LZ[Landing zones]
    H --> SB[Sandboxes]
    PL --> SS[Security subscription]
    LZ --> BP[Booking production subscription]
    LZ --> BT[Booking test subscription]
    BP --> G[Resource groups] --> Rs[Resources]
```

- **Components:** one Entra tenant holds identities. Management groups hold subscriptions, which hold resource groups, which hold resources.
- **Trust boundaries:** the tenant for identity, and the subscription for resources and billing.
- **Controls:** Azure Policy sets limits, and role assignments grant access. Both are inherited by everything below.
- **Failure:** a role given at a management group reaches every subscription under it, including those added later.

[Management groups](https://learn.microsoft.com/en-us/azure/governance/management-groups/overview) can be six levels deep, not counting the root and the subscription, but Microsoft [advises](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-management-groups) three to four at most. It also advises **against** separate management groups for production and test. Use separate subscriptions instead.

### Google Cloud

```mermaid
flowchart TB
    O[Organisation<br>linked to Cloud Identity] --> FS[Folder: security]
    O --> FW[Folder: workloads]
    O --> FX[Folder: sandboxes]
    FS --> PL[Project: log archive]
    FW --> PP[Project: booking production]
    FW --> PT[Project: booking test]
    PP --> Rs[Resources]
```

- **Components:** an organisation, optional folders, projects, and the resources in them.
- **Trust boundary:** the project. APIs are enabled, and most quotas are counted, for each project.
- **Controls:** allow policies grant access, deny policies block it, and organisation policies limit settings.
- **Failure:** the [effective allow policy](https://docs.cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy) is the union of a resource's own and everything inherited. You cannot take away inherited access by leaving it out lower down.

### Side by side

| | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Unit of separation | Account | Subscription | Project |
| Grouping | Organisational unit | Management group | Folder |
| Top | Organisation root | Tenant root group | Organisation |
| Limits from above | SCP | Azure Policy | Organisation policy, deny policy |
| Access given above is inherited | No. SCPs only limit, and access is given inside each account. | Yes, role assignments | Yes, allow policies |
| Home of identities | Each account, or IAM Identity Center | Entra tenant | Cloud Identity or Workspace |

The row on inheritance is where people go wrong. Someone who knows AWS may give a role at the top of Azure or Google Cloud and expect a limit. They have granted access to everything.

## 6. Choosing a structure

Ask these questions in order:

1. **What would hurt most if it leaked or stopped?** Give it its own account.
2. **Which systems need the same rules?** Group them. Group by rules, not by the company's departments, because departments change.
3. **Who needs to enter each account?** If the answer is "everyone", split it.
4. **Where do the logs go, and who can delete them?**
5. **Who owns each account and pays for it?** An account without an owner is never cleaned up.
6. **How do you get in when single sign-on is down?** Plan a tested emergency route.

## Key points

- Data, identities and settings are always your responsibility.
- Accounts, subscriptions and projects are security boundaries. Use them to limit damage.
- Keep workloads out of the management account, because SCPs do not limit it.
- Put logs where the people and systems that they record cannot change them.
- Azure and Google Cloud pass access down. An AWS SCP passes down only limits.
