# Lab guide: build and protect a baseline

<!-- lab: labs/week-08-terraform-baseline -->

Harbourline will build everything with Terraform from now on. That solves some problems and creates new ones: the state file knows every secret, and one careless plan can delete a database. You will meet both risks on your own computer, then build central logging that is hard to switch off.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | See what the state file holds | None | Free |
| 2 | Review a plan, and block a dangerous one | None | Free |
| 3 | Test a log archive | None | Free |
| 4 | Optional: build it, prove it and destroy it | AWS | A few cents |

Parts 1 to 3 run on your computer. Part 3 uses the same provider as week 6, and contacts no AWS account. The commands and outputs in parts 1 to 3 are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. You need Terraform 1.11 or later:

```bash
terraform version
cd labs/week-08-terraform-baseline
```

## Part 1: see what the state file holds

`state-lab/main.tf` uses `terraform_data`, a resource that is built in to Terraform. Nothing is created outside your computer. Read the file first. The password variable is marked `sensitive`.

**1. Apply it.**

<!-- run -->

```bash
cd state-lab
terraform init -input=false >/dev/null
terraform apply -input=false -auto-approve -no-color | tail -n 1
```

<!-- output -->

```text
Apply complete! Resources: 2 added, 0 changed, 0 destroyed.
```

In this exercise `-auto-approve` is safe. With a real account, never use it without a reviewed plan.

**2. Look for the password.** Terraform marked it as sensitive, so where can you still find it?

<!-- run -->

```bash
grep -c 'Not-A-Real-Password' terraform.tfstate
terraform show -no-color | grep password
```

<!-- output -->

```text
2
password = (sensitive value)
password = "Not-A-Real-Password"
```

The state file holds it in plain text, twice. `terraform show` hides one copy and prints the other, because this resource returns its input as a result, and the result is not marked. `sensitive` changes what is displayed. It does not encrypt anything, and as you see, it does not catch everything.

**3. Keep a value out of the state.** Mark the variable as ephemeral and try again:

<!-- run -->

```bash
sed 's/  sensitive   = true/  sensitive   = true\n  ephemeral   = true/' main.tf > changed.txt
grep -c ephemeral changed.txt
cp main.tf original.txt
cp changed.txt main.tf
terraform plan -input=false -no-color 2>&1 | grep '^Error'
cp original.txt main.tf
rm -f changed.txt original.txt
```

<!-- output -->

```text
1
Error: Invalid use of ephemeral value
```

Terraform refuses. An ephemeral value may be used only in places that do not store it, such as write-only arguments. Real resources offer these for some secrets. For example, `aws_db_instance` has `password_wo`. Better still, let the service create the password itself, so that Terraform never sees it.

**4. Answer in your notes.** Who can read Harbourline's state file if it is kept in a shared folder? What if it is committed to Git?

## Part 2: review a plan

**1. Save a plan, and apply exactly that plan.**

<!-- run -->

```bash
terraform plan -input=false -no-color -var 'retention_days=400' -out=one.tfplan | grep '^Plan'
terraform apply -input=false -no-color one.tfplan | tail -n 1
```

<!-- output -->

```text
Plan: 0 to add, 1 to change, 0 to destroy.
Apply complete! Resources: 0 added, 1 changed, 0 destroyed.
```

**2. Try to use an old plan.** Two people make plans at the same time, and one is applied first:

<!-- run -->

```bash
terraform plan -input=false -var 'retention_days=500' -out=first.tfplan >/dev/null
terraform plan -input=false -var 'retention_days=90' -out=second.tfplan >/dev/null
terraform apply -input=false -no-color first.tfplan | tail -n 1
terraform apply -input=false -no-color second.tfplan 2>&1 | grep '^Error'
```

<!-- output -->

```text
Apply complete! Resources: 0 added, 1 changed, 0 destroyed.
Error: Saved plan is stale
```

This protects you. The second plan was reviewed against a situation that no longer exists.

**3. Block a dangerous plan.** Renaming a database looks harmless in a code review. Look at the plan instead:

<!-- run -->

```bash
sed 's/triggers_replace = \["booking"\]/triggers_replace = ["bookings"]/' main.tf > renamed.txt
cp main.tf original.txt
cp renamed.txt main.tf
terraform plan -input=false -var 'retention_days=500' -out=rename.tfplan >/dev/null
terraform show -json rename.tfplan > plan.json
python ../gate.py plan.json
echo "exit code $?"
```

<!-- output -->

```text
replace terraform_data.database: NEEDS APPROVAL
1 change(s), 1 need approval.
exit code 1
```

"Replace" means **delete, then create**. A replaced database starts empty. `gate.py` stops the pipeline until a person has named the resource:

<!-- run -->

```bash
python ../gate.py plan.json --approve terraform_data.database
echo "exit code $?"
cp original.txt main.tf
rm -f original.txt renamed.txt
```

<!-- output -->

```text
replace terraform_data.database: approved
1 change(s), 0 need approval.
exit code 0
```

**4. Is `plan.json` safe to share?** Search it for the password. Then say how long a pipeline should keep plan files, and who should be able to download them.

**5. Destroy everything, and prove it.**

<!-- run -->

```bash
terraform destroy -input=false -auto-approve -no-color | tail -n 1
terraform state list | wc -l
grep -c 'Not-A-Real-Password' terraform.tfstate.backup
```

<!-- output -->

```text
Destroy complete! Resources: 2 destroyed.
0
2
```

The resources are gone, but the backup of the state still holds the password. Delete the local files:

<!-- run -->

```bash
rm -rf terraform.tfstate terraform.tfstate.backup .terraform .terraform.lock.hcl plan.json one.tfplan first.tfplan second.tfplan rename.tfplan
ls
cd ..
```

<!-- output -->

```text
main.tf
```

## Part 3: test a log archive

`log-archive/` is a reusable module: one CloudTrail trail for every region, and a bucket that is hard to erase. Read `main.tf` with the diagram in the [theory](theory.md#4-central-logging) next to you.

**1. Run its tests.**

<!-- run -->

```bash
cd log-archive
terraform init -input=false >/dev/null && terraform test -no-color | tail -n 1
```

<!-- output -->

```text
Success! 5 passed, 0 failed.
```

**2. Write a test of your own.** What does the module do with a bad name? Save this as `tests/name.tftest.hcl`:

<!-- file: log-archive/tests/name.tftest.hcl -->

```hcl
mock_provider "aws" {}

run "a_bad_name_is_refused" {
  command = plan

  variables {
    name = "Harbourline Logs"
  }
}
```

<!-- run -->

```bash
terraform test -no-color -filter=tests/name.tftest.hcl 2>&1 | grep -m 1 'Use 3 to 30'
```

<!-- output -->

```text
Use 3 to 30 lower-case letters, digits and hyphens, starting with a letter.
```

A clear message before anything is created is better than an AWS error half way through. The test fails, although the module did the right thing. Say that you expect this:

<!-- run -->

```bash
sed '$d' tests/name.tftest.hcl > name.txt
printf '\n  expect_failures = [var.name]\n}\n' >> name.txt
mv name.txt tests/name.tftest.hcl
terraform test -no-color | tail -n 1
```

<!-- output -->

```text
Success! 6 passed, 0 failed.
```

**3. Break it three times.** Make each change alone, predict which test fails, run the tests, and undo it with `git restore main.tf`:

1. Remove the condition from `CloudTrailWritesLogs`.
2. Set `restrict_public_buckets` to `false`.
3. Remove the statement `NobodyDeletesLogs`.

**4. Find what the tests miss.** Remove `depends_on` from the trail. The tests still pass. What would happen in AWS, and why can a mock not show it?

<details>
<summary>Answer</summary>

Terraform might create the trail before the bucket policy. CloudTrail checks that it can write when the trail is created, so the apply fails, but only sometimes. A mock provider accepts every request in any order. It tests your code's intentions, not the behaviour of AWS. You still need one real deployment in a test account.

</details>

**5. Attack the design.** You have stolen an administrator role in the account that holds this trail and bucket. List the ways to hide what you do. Then say which are stopped by the bucket policy, by the policy in the output `protect_logging_scp`, and by keeping the bucket in another account.

<details>
<summary>Answer</summary>

| Attack | Stopped by |
| --- | --- |
| Delete log files | The bucket policy, until the administrator changes the policy |
| Change the bucket policy, then delete | Only a separate account, or Object Lock in compliance mode |
| Stop or delete the trail | The SCP, if it is attached above this account. SCPs do not limit the management account. |
| Change a log file | Nothing stops it, but file validation and versions show it |
| Shorten the lifecycle rule | Only a separate account or Object Lock |

One account cannot protect logs from its own administrator. This is why week 4 put them in a separate one.

</details>

## Part 4, optional: build it, prove it and destroy it

This part has not been tested against a live account.

**Cost.** CloudTrail delivers the [first copy of management events](https://aws.amazon.com/cloudtrail/pricing/) to S3 without charge. If your account already has a trail, a second copy costs 2 US dollars for each 100,000 events. Storage for a day costs less than a cent. Check for existing trails first: `aws cloudtrail describe-trails`.

**Permissions.** You need to manage CloudTrail and one S3 bucket. Use your own lab account from the [setup guide](../../docs/lab-environment-setup.md#a-safe-cloud-account).

1. Create a file named `main.tf` in a new folder **outside** this repository:

   ```hcl
   provider "aws" {
     region = "eu-west-2"
     default_tags {
       tags = { Project = "cloud-security-academy", Lab = "week-08" }
     }
   }

   module "logs" {
     source        = "/full/path/to/labs/week-08-terraform-baseline/log-archive"
     name          = "academy-week-08"
     allow_destroy = true
   }

   output "bucket" {
     value = module.logs.bucket_name
   }
   ```

2. Confirm the account, then plan, read and apply:

   ```bash
   aws sts get-caller-identity
   terraform init
   terraform plan -out=lab.tfplan
   terraform apply lab.tfplan
   ```

3. **Prove that it works.** Wait about 15 minutes, then list the files:

   ```bash
   aws s3 ls "s3://$(terraform output -raw bucket)/AWSLogs/" --recursive | head
   ```

4. **Prove that it is protected.** Try to delete one file with `aws s3 rm`. You should see `AccessDenied`.
5. **Destroy it:** `terraform destroy`. Read the list before you agree.
6. **Prove that it is gone:**

   ```bash
   aws cloudtrail describe-trails --query 'trailList[?Name==`academy-week-08`]'
   aws s3 ls | grep academy-week-08
   ```

   The first command should print `[]`, and the second nothing. Check your billing page tomorrow.

`allow_destroy = true` is right for this lab and wrong for real logs.

## Clean up

From `labs/week-08-terraform-baseline`, run `git restore .` if you changed files that you do not want to keep, copy `name.tftest.hcl` to your notes and delete it, and delete `log-archive/.terraform`.

## Evidence to keep

- Your own test, `name.tftest.hcl`
- Your notes on what the state and plan files hold, and who should read them
- The output of `gate.py`, and your explanation of "replace"
- Your three predictions in part 3, and the output of each failed test
- Your table of attacks and controls
- If you did part 4, the proof that it worked and the proof that it is gone, without account IDs

## Further challenges

- Give `gate.py` a list of resource types, such as databases and log buckets, that may never be approved on the command line.
- Add Object Lock to the module as an option. What becomes harder in a lab?
- Write a test which proves that the SCP output does not block `cloudtrail:LookupEvents`.
