# Theory: Terraform baseline and logging

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. Infrastructure as code

With infrastructure as code, you describe what should exist, and a tool makes it so. For security this brings four benefits:

| Benefit | What it gives you |
| --- | --- |
| Review | Somebody reads a change before it happens |
| Repetition | Every account gets the same baseline |
| Testing | A mistake can fail on a laptop, not in production |
| History | You can see who changed what, and why |

It also brings new risks: one mistake is repeated everywhere, the pipeline is very powerful, and the state file is sensitive.

### How Terraform works

- **Configuration:** the `.tf` files that say what you want
- **Provider:** a plugin that talks to one platform. `.terraform.lock.hcl` records its version and checksums, so commit that file.
- **State:** Terraform's record of what it built
- **Plan:** the difference between what you want and what exists
- **Apply:** making the changes in the plan

### Modules and tests

A **module** is a folder of configuration that you can reuse. A good security module has safe defaults and refuses unsafe input:

```hcl
variable "retention_days" {
  type    = number
  default = 365

  validation {
    condition     = var.retention_days >= 90
    error_message = "Keep logs for at least 90 days."
  }
}
```

[`terraform test`](https://developer.hashicorp.com/terraform/language/tests) runs the module and checks conditions. With a **mock provider** it creates nothing and needs no account. A mock accepts everything, so it checks your intentions. It cannot tell you that AWS will refuse your bucket policy.

### Drift

**Drift** is a difference between the code and reality, often because someone changed a setting by hand during an incident. `terraform plan` shows it for the resources in the state. It says nothing about resources that Terraform never knew. Run a plan on a schedule, and treat drift in a security control as an alert.

## 2. State

Terraform stores most values it knows about each resource, including passwords, in plain text.

| Feature | Hides from the screen | Keeps out of state and plan files |
| --- | --- | --- |
| [`sensitive`](https://developer.hashicorp.com/terraform/language/manage-sensitive-data) | Yes | **No** |
| `ephemeral` variables, from version 1.10 | Yes | Yes |
| Write-only arguments, from version 1.11 | Yes | Yes |

The best answer comes from week 7: let the service create the secret, and give Terraform only its name.

### Where to keep it

Never commit state to Git. Use a remote store, called a backend:

```hcl
terraform {
  backend "s3" {
    bucket       = "harbourline-terraform-state"
    key          = "baseline/production.tfstate"
    region       = "eu-west-2"
    encrypt      = true
    use_lockfile = true
  }
}
```

| Risk | Control |
| --- | --- |
| Someone reads the secrets | A private bucket in a restricted account, with access for the pipeline only |
| Two people apply at once | Locking. [`use_lockfile`](https://developer.hashicorp.com/terraform/language/backend/s3) must be turned on. Older guides use a DynamoDB table, which is deprecated. |
| State is damaged or deleted | Versioning on the bucket, and a restore that you have practised |
| One mistake reaches everything | Separate state for each environment, in separate accounts |

In Azure and Google Cloud, the [`azurerm`](https://developer.hashicorp.com/terraform/language/backend/azurerm) and [`gcs`](https://developer.hashicorp.com/terraform/language/backend/gcs) backends lock without extra settings.

## 3. A safe pipeline

Who can change production? If the pipeline has an administrator role, the answer is everyone who can make the pipeline run their code.

```mermaid
flowchart LR
    D[Engineer] -->|pull request| P[Plan job]
    P -->|read-only role| C[(Cloud account)]
    P --> R{Review of code<br>and plan}
    R -->|merge| G[Production environment<br>needs approval]
    G --> A[Apply job]
    A -->|write role| C
    A -->|locked state| S[(State bucket)]
```

Reading the diagram:

- **Trust boundary:** between the pull request and the merge. Code to the left has not been reviewed.
- **Controls:** two roles, a review, an approval and a gate for deletions.
- **Dependency and failure:** if the pipeline is unavailable, you need a tested emergency route. Changes made that way must return to the code.

### Two roles

**A plan runs code.** Providers, modules and data sources all run while planning, so somebody who opens a pull request can use the plan role.

| Role | Used by | Rights |
| --- | --- | --- |
| Plan | Pull requests | Read settings. Not data, and no changes. |
| Apply | The approved production environment only | Changes, limited to what this code manages |

AWS's `ReadOnlyAccess` policy is broader than its name suggests. It can read files in S3. `SecurityAudit` reads settings and is a better start for a baseline.

There is a difficulty: a normal plan has to read the state, and the state contains secrets. Keep secrets out of state, and split the state so that a plan role reads only what it needs. For sensitive systems, plan only after review.

### Which token may use a role

GitHub issues each run an OIDC token, as in week 5. The `sub` claim should match exactly:

| Role | Claim |
| --- | --- |
| Plan | `repo:harbourline/baseline:pull_request` |
| Apply | `repo:harbourline/baseline:environment:production` |

The `environment` form helps only if the environment has [protection rules](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws), such as a required reviewer. Without them, anyone who can push a workflow can name the environment.

**The format has changed.** For [repositories created after 15 July 2026](https://docs.github.com/en/actions/reference/security/oidc), the claim also has the ID of the owner and of the repository, for example `repo:harbourline@123456/baseline@456789:environment:production`. A name can be given up and registered by someone else, but an ID cannot. Older repositories keep the short form until they opt in, or are renamed or transferred. Check which form yours uses. Do not solve a mismatch with a wildcard.

### Read the plan

| In the plan | Ask |
| --- | --- |
| Create | Is it public? Who pays? |
| Update | Does it weaken a control? |
| **Replace** | It is deleted first. Is there data in it? |
| **Delete** | Who depends on it? Can we restore it? |

Save the plan and apply that file. Then you apply what you reviewed, and Terraform refuses if the state has changed since. Plan files can contain secrets, so restrict them and delete them soon.

To protect resources that must never go, add `prevent_destroy` in the code and deletion protection in the service. The first stops Terraform only while the code still contains the resource.

## 4. Central logging

An attacker with administrator rights tries to stop or erase the logs. So logs must leave the account where they are made.

```mermaid
flowchart LR
    subgraph W[Workload accounts]
        E[API activity]
    end
    subgraph L[Log archive account]
        B[(Locked bucket)]
    end
    E -->|organisation trail| B
    SCP[SCP: do not stop logging] -.-> W
    B -->|read only| T[Security team]
```

Reading the diagram:

- **Trust boundary:** the log archive account. Workload administrators cannot enter it.
- **Controls:** the SCP stops workload accounts from switching off logging. The bucket policy accepts only our trail and refuses deletion.
- **Failure:** if the bucket policy is wrong, logs stop arriving and nobody is told. Alert when no new log has arrived.

### A good trail

- It covers **every region**, including those you do not use. Attackers like quiet regions.
- It covers every account. An [organisation trail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html) is created in each member account.
- [Log file validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) is on. CloudTrail signs a list of hashes, so a changed or missing file can be found. It detects, and does not prevent.
- Data events, such as reading a file in S3, are **not** included unless you add them, and they cost more.

### Protect the bucket

The bucket policy lets CloudTrail write, but the CloudTrail service works for every AWS customer. The condition [`aws:SourceArn`](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html) names your trail. Without it, someone else's trail could write into your bucket.

| Control | Stops | Does not stop |
| --- | --- | --- |
| Deny on delete | Mistakes, and users who cannot change the policy | An administrator who changes the policy first |
| Versioning | Loss by overwriting | Deleting versions |
| [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), compliance mode | Everyone, including the root user, until the period ends | Mistakes in the period you chose. You also cannot delete, and you pay. |
| Separate account | Administrators of workload accounts | Administrators of the log account |

### Two service control policies

**Protect logging.** Deny `cloudtrail:StopLogging`, `DeleteTrail`, `UpdateTrail` and `PutEventSelectors`. Remember from week 4 that SCPs do not limit the management account.

**Allow only some regions.** This keeps attackers and mistakes out of unused regions. But global services such as IAM are called through one region, often `us-east-1`. A simple rule that denies every other region breaks them, so it needs a list of exemptions. Test it on one account first.

### Cost

The [first copy of management events](https://aws.amazon.com/cloudtrail/pricing/) in S3 has no CloudTrail charge. Each further copy costs 2 US dollars for 100,000 events, and data events cost 0.10. You also pay for storage, so choose a retention period and move old logs to a cheaper class. Decide the period from the law, from contracts and from how late you usually discover an attack.

### Azure and Google Cloud

| | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Management activity | CloudTrail | [Activity log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) | [Admin Activity audit logs](https://docs.cloud.google.com/logging/docs/audit) |
| Kept by default | 90 days of event history | 90 days | 400 days |
| Can it be switched off? | A trail can. Event history cannot. | The log cannot. Its export can. | No |
| Send to a central place | Organisation trail | Diagnostic settings, enforced with Azure Policy | Aggregated sink for the organisation |
| Storage that cannot be erased | Object Lock | Immutable blob storage | Bucket Lock |

In all three clouds, records of who **read** your data are limited or off by default for many services. Turn them on for sensitive data, and check the cost.

## Key points

- `sensitive` hides a value on the screen. The state still has it.
- A plan runs code, so give pull requests a role that cannot change or read data.
- "Replace" means delete. Stop for approval.
- Match the exact OIDC subject, in the format that your repository uses.
- One account cannot protect its logs from its own administrator.
- A passing mock test is not proof that the cloud will accept your design.
