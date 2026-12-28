# Assignment: a baseline that Larkfield can trust

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** has asked you to review its Terraform before it is used in three AWS accounts. A contractor wrote it quickly. "It works," says the IT lead, "but the insurer wants to know whether we would notice a break-in, and whether a mistake in a pull request could reach production."

Everything is synthetic. **Do not apply this configuration to any account.**

## 1. Repair the baseline

The files are in `labs/week-08-terraform-baseline/assignment`. At the start, all nine tests fail:

```bash
cd labs/week-08-terraform-baseline/assignment
terraform init
terraform test
```

Edit `main.tf` and `variables.tf` until all nine pass.

### Constraints

- Do not edit the tests.
- Keep the names of the existing resources and variables.
- `retention_days` must control how long logs are kept. At the start it does nothing.
- `var.repository` holds the name exactly as it appears in the token, either `owner/name` or `owner@id/name@id`. Refuse a value with a wildcard.
- Do not add an access key or any other secret.

The tests do not find every fault. Reviewers will run more, so read the whole configuration.

## 2. Review a plan

A colleague sends this summary and asks for a quick approval on a Friday afternoon:

```text
  ~ update   aws_cloudtrail.main               is_multi_region_trail: true -> false
  ~ update   aws_s3_bucket_versioning.logs     status: "Enabled" -> "Suspended"
-/+ replace  aws_db_instance.records           db_name: "records" -> "patient_records"
  - destroy  aws_s3_bucket.old_exports
  + create   aws_iam_user.contractor
```

The message says, "Saves some money, tidies names. Nothing risky."

Write no more than one page for the colleague, copied to the IT lead:

1. Your decision, in the first sentence.
2. For each line: what happens, the risk, and approve, change or refuse.
3. What you need to see before anything is deleted or replaced.
4. A safer order for the parts that should go ahead, with a way back for each.

## 3. Design state and deployment

Write two pages at most, with one diagram, for three accounts: development, production and log archive.

1. Where is the state kept, who can read it, how is it locked, and how would you restore it?
2. Which roles exist, who or what may use each, and what may they do? Include how the plan role reads the state.
3. What must happen between a pull request and a change in production?
4. Where do the logs go, and what could an administrator of the production account still do to them?
5. How would you learn within a day that logs had stopped arriving?
6. What is the emergency route when the pipeline is down, and how do such changes return to the code?
7. What did your tests not prove? Name at least two things that need a real account.

## Submission

Add a folder named `week-08` to your portfolio repository, on a branch with a pull request:

```text
week-08/
├── main.tf
├── variables.tf
├── .terraform.lock.hcl
├── test-output.txt
├── plan-review.md
└── deployment-design.md
```

Do not submit state files, plan files or the `.terraform` folder.

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `terraform fmt -check` and `terraform validate` succeed, and all nine tests pass
- The plan review has a decision for every line
- The design says who can read the state
- Limits of the tests are stated, and nothing claims to have been deployed
- No real account IDs, names or credentials appear
