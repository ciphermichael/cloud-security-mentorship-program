# Theory: identity and access management

Read sections 1 to 3 before lab part 1, and sections 4 to 6 before lab part 2.

## 1. Two questions

Every access system answers two questions:

- **Authentication:** who are you? The proof may be a password and MFA, an access key, or a signed token.
- **Authorisation:** what may you do? Policies or role assignments decide this.

Most cloud identity failures come from one of three causes:

| Cause | Example |
| --- | --- |
| A credential that lasts too long | An access key created two years ago is still active |
| Permission that is too wide | An application role can use every S3 action |
| Trust that is too open | A role can be assumed by any GitHub repository |

A strong login does not help if the identity behind it can do everything. You need to control all three.

## 2. Identities in AWS

| Identity | Credential | Use it for |
| --- | --- | --- |
| Root user | Password, MFA | The few tasks that only root can do |
| IAM user | Password or access key that lasts until removed | Cases where nothing better works |
| IAM role | Temporary credentials from AWS STS | Applications, automation and people through single sign-on |

A **role** has two separate policies, and beginners often confuse them:

- The **trust policy** says who may assume the role.
- The **permissions policy** says what the role can do.

A role with narrow permissions and an open trust policy is still a problem, because strangers can use those permissions. Always read both.

```mermaid
flowchart LR
    P[Person] -->|signs in with MFA| I[Identity provider]
    I -->|token| S[AWS STS]
    G[GitHub workflow] -->|OIDC token| S
    E[Server] -->|instance role| S
    S -->|temporary credentials| R[IAM role]
    R -->|allowed API calls| D[(Data and services)]
    subgraph AWS account
        S
        R
        D
    end
```

Reading the diagram:

- **Components:** the identity provider holds user accounts, STS issues temporary credentials, and the role holds permissions.
- **Data flow:** nobody stores a long-lived AWS key. Each caller exchanges a proof of identity for credentials that expire.
- **Trust boundary:** the edge of the AWS account. The role's trust policy guards it, so conditions there matter most.
- **Controls:** MFA at the provider, conditions in the trust policy, least privilege on the role, and CloudTrail recording each use.
- **Dependencies and failure:** if the identity provider is down, people cannot sign in. This is why organisations keep a tested, monitored emergency ("break-glass") role.

### Federation for workloads

A CI pipeline does not need a stored AWS key. GitHub can issue an OIDC token for each run, and an AWS role can trust it. The trust policy must check the `sub` claim, which names the repository:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:harbourline/booking-api:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

GitHub issues tokens to every repository on GitHub. Without a specific `sub`, [workflows outside your control can assume the role](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html). AWS now rejects a GitHub trust policy whose `sub` is missing or only a wildcard. A value such as `repo:*` is still far too broad.

For [repositories created after 15 July 2026](https://docs.github.com/en/actions/reference/security/oidc), the claim also contains the IDs of the owner and the repository, for example `repo:harbourline@123456/booking-api@456789:ref:refs/heads/main`. Use the form that your repository sends.

## 3. How AWS decides

A statement has an effect, actions, resources and optional conditions:

```json
{
  "Sid": "ReadTicketTemplates",
  "Effect": "Allow",
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::harbourline-tickets/*"
}
```

For a role or user acting inside one account, AWS combines every policy that applies:

```mermaid
flowchart TD
    A[Request] --> B{Explicit deny in any policy?}
    B -->|yes| X[Deny]
    B -->|no| C{Allowed by RCPs and SCPs?}
    C -->|no| X
    C -->|yes| D{Allowed by the identity policy?}
    D -->|no| X
    D -->|yes| E{Allowed by the permissions boundary, if set?}
    E -->|no| X
    E -->|yes| F{Allowed by the session policy, if set?}
    F -->|no| X
    F -->|yes| Y[Allow]
```

This diagram leaves out resource-based policies, such as S3 bucket policies. In the same account they can grant access without an identity policy, and in some cases a boundary does not limit them. KMS key policies and role trust policies have their own rules. The [AWS evaluation guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) is the authority.

Remember four rules:

1. **Everything is denied until something allows it.** The root user of a standalone account is the exception.
2. **An explicit deny always wins.**
3. **SCPs, RCPs and boundaries never grant access.** They set the maximum. An action needs an allow in the identity policy as well.
4. **SCPs do not limit the management account,** so do not run workloads there.

### Conditions have a trap

`StringNotEquals` is true when the key is **missing** from the request. In a deny statement that is usually what you want. In an allow statement it can grant access by accident. The `IfExists` suffix also passes when the key is missing. Always ask: what happens if this key is not there?

### Region limits need an exemption

A common SCP denies every action outside approved regions. IAM is a global service whose requests are handled in `us-east-1`, so a simple rule for London blocks IAM as well. Use `NotAction` to exempt the global services you need. Test on one account before you apply it widely.

## 4. How permissions become privilege escalation

Some permissions let an identity give itself more:

| Permission | How it is abused |
| --- | --- |
| `iam:AttachUserPolicy` on `*` | Attach `AdministratorAccess` to yourself |
| `iam:CreatePolicyVersion` | Rewrite a policy that you already have |
| `iam:CreateAccessKey` on `*` | Create a key for a more powerful user |
| `iam:UpdateAssumeRolePolicy` on `*` | Make a powerful role trust you |
| `iam:PassRole` on `*` with `ec2:RunInstances` | Start a server with a powerful role, then use its credentials |

`iam:PassRole` is a permission, not an API call. CloudTrail has [no event for it](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html), so look for the call that received the role, such as `RunInstances`.

To fix these, limit the resource to named roles or a path. For `iam:PassRole`, also set `iam:PassedToService`. If a team must create roles, require a permissions boundary so that a new role cannot exceed the team's own limit.

## 5. Azure and Google Cloud

The ideas carry over, but the models differ.

| | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Permission is attached to | An identity or a resource | A scope | A resource, project, folder or organisation |
| Unit | Policy document | Role assignment: who, role, scope | Binding: members, role |
| Inheritance | SCPs apply down the organisation | Management group → subscription → resource group → resource | Organisation → folder → project → resource |
| Workload identity | IAM role | Managed identity or service principal | Service account |
| Broad roles to avoid | `AdministratorAccess` | Owner, User Access Administrator | Owner, Editor |

### Azure has two role systems

**Microsoft Entra roles** manage the directory: users, groups and applications. **Azure roles** manage resources such as storage and virtual machines. They are separate by default, but a Global Administrator can [elevate their access](https://learn.microsoft.com/en-us/azure/role-based-access-control/rbac-and-directory-admin-roles) and gain User Access Administrator over every subscription in the tenant. Protect and monitor that role accordingly.

Microsoft [recommends](https://learn.microsoft.com/en-us/azure/role-based-access-control/best-practices) at most three owners per subscription, roles assigned to groups instead of users, narrow scopes, and Privileged Identity Management for time-limited access.

### Google Cloud points to check

- **Basic roles.** Owner, Editor and Viewer cover almost every service. Google says [not to grant basic roles in production unless there is no alternative](https://docs.cloud.google.com/iam/docs/roles-overview).
- **Service account keys.** Anyone who holds a key can use it. Google [recommends avoiding them](https://docs.cloud.google.com/iam/docs/best-practices-service-accounts) and using workload identity federation.
- **Impersonation.** `roles/iam.serviceAccountTokenCreator` lets a user act as a service account. If the account has more access than the user, this is privilege escalation.
- **Public members.** `allUsers` means anyone on the internet. `allAuthenticatedUsers` means anyone with a Google account, not only your staff.

## 6. From findings to risk

A scanner's severity is a starting point. To rank a finding, ask:

1. **Reach:** who can use it? Anyone, a partner, or one employee?
2. **Impact:** what can they do with it?
3. **Combination:** does another finding make it worse?
4. **Confidence:** has the tool seen everything it needed?

The third question matters most. An open trust policy on a role that can only read metrics is a concern. The same trust policy on an administrator role is an emergency.

The fourth is often forgotten. If a scanner is refused access, it has learned nothing. A tool that reports this as "0 findings" gives false comfort, so academy tools use four results: pass, fail, error and not assessed.

## Common mistakes

| Mistake | Better approach |
| --- | --- |
| Starting with `*` and planning to narrow it later | Start with nothing and add what a test shows is needed |
| Deleting an old key straight away | Find the owner and the use, deactivate, wait, then delete |
| Rotating a key that should not exist | Replace it with a role |
| Reading only the permissions policy | Read the trust policy too |
| Treating MFA as a fix for excess permission | Fix both |

## Relevant standards

| Topic | CIS AWS Foundations Benchmark 5.0.0 | Security Hub |
| --- | --- | --- |
| Root user access key | 1.3 | IAM.4 |
| Root user MFA | 1.4 | IAM.9 |
| MFA for console users | 1.9 | IAM.5 |
| Credentials unused for 45 days | 1.11 | IAM.22 |
| Key rotation every 90 days | 1.13 | IAM.3 |
| External access analyzer | 1.19 | IAM.28 |

The numbers come from the [Security Hub IAM controls](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html), checked on 28 December 2026. Numbers change between benchmark versions, so always name the version.
