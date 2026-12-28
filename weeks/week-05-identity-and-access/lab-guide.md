# Lab guide: find and fix excessive access

**Harbourline** is a fictional ferry company that sells tickets online. A contractor left recently, and nobody has reviewed access for two years. You are the new cloud security engineer. The company's data here is synthetic.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Write a least-privilege policy | None | Free |
| 2 | Assess an AWS account from a snapshot | None | Free |
| 3 | Review Azure and Google Cloud access | None | Free |
| 4 | Optional: assess your own AWS account | AWS | No charge expected |

```mermaid
flowchart LR
    A[Policies you edit] --> E[evaluate.py]
    E --> D[Correct or wrong decisions]
    S[Account snapshot] --> T[iam-assessment]
    T --> R[Findings report]
    L[Your AWS account] -. optional part 4, read-only role .-> S
```

Parts 1 to 3 run on your computer and contact no cloud service. In part 4 the collector crosses into your AWS account with a read-only role. The snapshot it writes is sensitive, because it describes your account's weaknesses.

## Setup

You need Git and Python 3.12. From the repository root:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e shared/python -e projects/02-aws-iam-assessment
iam-assessment --help
```

On Windows, use WSL. The last command should print a usage message that lists `collect` and `assess`.

## Part 1: write a least-privilege policy

The `booking-api` application reads and saves bookings and reads ticket templates. Its current policy allows every DynamoDB and S3 action.

**1. See what is wrong.**

```bash
cd labs/week-05-iam
python evaluate.py booking-api
```

The last line should be `4 of 9 decisions are correct.` Every wrong line is something the application can do and should not.

**2. Plan before you edit.** Open `booking-api/requests.json` and complete this table in your notes for each allowed request:

| Need | Action | Resource |
| --- | --- | --- |
| Read one booking | `dynamodb:GetItem` | |

**3. Edit `booking-api/identity.json`** and run the script until all nine are correct. Do not edit `requests.json`, because it is the specification.

**4. Compare.** Try it yourself before opening this.

<details>
<summary>One correct policy</summary>

<!-- test: booking-api -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "UseBookings",
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
      "Resource": "arn:aws:dynamodb:eu-west-2:111122223333:table/bookings"
    },
    {
      "Sid": "FindBookingsByDate",
      "Effect": "Allow",
      "Action": "dynamodb:Query",
      "Resource": "arn:aws:dynamodb:eu-west-2:111122223333:table/bookings/index/by-date"
    },
    {
      "Sid": "ReadTicketTemplates",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::harbourline-tickets/templates/*"
    }
  ]
}
```

The index has its own ARN. A policy that names only the table does not allow a query on the index. The policy needs no deny statements, because anything not allowed is already denied.

</details>

**5. Break it on purpose.** Add a second statement that denies `dynamodb:*` on `*` and run the script again. Three decisions change. Which rule from the theory explains this? Remove the statement afterwards.

> `evaluate.py` is a teaching model. It covers identity policies, boundaries and SCPs, and stops with an error on anything else. For real policies, use the IAM policy simulator and test in a non-production account.

## Part 2: assess an AWS account

A colleague with access has collected a snapshot of Harbourline's account.

**1. Run the assessment** from the repository root:

```bash
cd ../..
iam-assessment assess projects/02-aws-iam-assessment/data/harbourline-snapshot.json
echo $?
```

The third line should be:

```text
Score: 67.6%. Coverage: 97.4%. Failed: 0 critical, 7 high, 5 medium, 0 low. INCOMPLETE: some checks could not be assessed.
```

The exit code is `1`, which means at least one High finding. A pipeline can use it to stop a release.

**2. Find the gap.** One result is `NOT_ASSESSED`. Which check, where and why? What would you ask for, and what must you not tell your manager yet?

**3. Look for combinations.** For each role with a finding, open the snapshot and answer:

- Who can assume it?
- What can it do?
- Does it appear in more than one finding?

One role appears in a chain that needs action today. You will explain it in the assignment.

**4. Save a report.**

```bash
mkdir -p reports
iam-assessment assess projects/02-aws-iam-assessment/data/harbourline-snapshot.json \
  --format html --output reports/harbourline.html
```

Open the file in a browser. Git ignores `reports/` so that you do not commit a real report by mistake.

## Part 3: review Azure and Google Cloud

**1. Azure.** `labs/week-05-iam/data/azure-role-assignments.json` has the same fields as `az role assignment list --all`. Save this as `review_azure.py` in the folder `labs/week-05-iam`:

<!-- test: azure-script -->

```python
import json
from pathlib import Path

PRIVILEGED = {"Owner", "User Access Administrator", "Role Based Access Control Administrator"}

assignments = json.loads(Path("data/azure-role-assignments.json").read_text(encoding="utf-8"))
owners = 0
for item in assignments:
    role = item["roleDefinitionName"]
    whole_subscription = "/resourceGroups/" not in item["scope"]
    if role == "Owner" and whole_subscription:
        owners += 1
    if role in PRIVILEGED and whole_subscription:
        guest = " GUEST" if "#EXT#" in item["principalName"] else ""
        print(f"{role}: {item['principalType']} {item['principalName']}{guest}")
print(f"Subscription owners: {owners}")
```

Run it from that folder with `python review_azure.py`. Expected output:

<!-- test: azure-output -->

```text
Owner: User sam@harbourline.example
Owner: User alex@harbourline.example
Owner: Group platform-admins
Owner: User priya@harbourline.example
User Access Administrator: User contractor_outlook.com#EXT#@harbourline.example GUEST
Subscription owners: 4
```

Answer these in your notes:

- Why is the guest's role as serious as Owner?
- The script counts a group as one owner. Why might the real number be higher?
- `deploy-pipeline` has two assignments. Which one makes the other pointless?

**2. Google Cloud.** Write your own script for `data/gcp-iam-policy.json`. It has the format of `gcloud projects get-iam-policy --format=json`. Your script must report:

- every basic role and who holds it
- every binding that includes `allUsers` or `allAuthenticatedUsers`
- every default service account with a broad role
- every group or user that can impersonate service accounts

You should find four bindings that need attention and two that look reasonable. A binding can match more than one rule.

## Part 4 (optional): assess your own AWS account

> **Not live-tested.** The Terraform passes `terraform validate`, and the collector is tested against a mock. Nobody has yet run this part in a real account for the academy. If you do, please report the result in an issue without including any account details.

**Only use an account that you own or have written permission to assess.**

| | |
| --- | --- |
| Creates | One IAM role, one inline policy, one external access analyzer |
| Cost | IAM has no charge, and AWS provides the [external access analyzer at no additional charge](https://aws.amazon.com/iam/access-analyzer/pricing/). Unused-access and internal-access analyzers do cost money, and this lab does not create them. |
| You need | An IAM user with MFA and permission to create the resources above |
| The new role can | Read IAM configuration and list analyzers. See [the policy](../../projects/02-aws-iam-assessment/policies/collector-permissions.json). |

**1. Check which account you are using.** Do this every time.

```bash
aws sts get-caller-identity
```

**2. Create the role.** Replace the ARN with your own user's ARN, and read the plan before you type `yes`.

```bash
cd labs/week-05-iam/terraform
terraform init
terraform apply -var 'learner_arn=arn:aws:iam::111122223333:user/your-name'
```

The plan should say `3 to add, 0 to change, 0 to destroy`. If your account already has an external access analyzer in the region, add `-var 'create_analyzer=false'`.

**3. Add a profile** to `~/.aws/config`, using your own account ID and MFA device:

```ini
[profile academy-reader]
role_arn = arn:aws:iam::111122223333:role/academy-iam-reader
source_profile = default
mfa_serial = arn:aws:iam::111122223333:mfa/your-device
region = eu-west-2
```

**4. Collect and assess.** Return to the repository root first.

```bash
cd ../../..
mkdir -p snapshots
iam-assessment collect --profile academy-reader --region eu-west-2 --output snapshots/mine.json
iam-assessment assess snapshots/mine.json
```

Git ignores `snapshots/`. Do not share the file.

**5. Clean up.** Use the same variables as when you applied.

```bash
rm snapshots/mine.json
cd labs/week-05-iam/terraform
terraform destroy -var 'learner_arn=arn:aws:iam::111122223333:user/your-name'
aws iam get-role --role-name academy-iam-reader
```

The last command should fail with `NoSuchEntity`, which proves that the role is gone. Remove the profile from `~/.aws/config` too. AWS may keep a service-linked role named `AWSServiceRoleForAccessAnalyzer`, which has no charge.

## Evidence to keep

- Your `identity.json` and the output showing 9 of 9
- Your notes on the gap and the role chain from part 2
- Your Google Cloud script and its output
- Your answers to the questions in parts 1 to 3

Do not include real account IDs, user names or reports.

## Further challenges

- Add a `boundary.json` to `booking-api` that allows only DynamoDB. Predict which decisions change before you run it.
- Add support for one more condition operator to `evaluate.py`, with tests.
- Write a check for project 02 that reports users who belong to no group.
