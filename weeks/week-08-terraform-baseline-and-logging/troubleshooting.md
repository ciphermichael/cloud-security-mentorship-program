# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Terraform

| Symptom | Cause | Fix |
| --- | --- | --- |
| `terraform: command not found` | Terraform is not installed, or not on the path | Follow the [official instructions](https://developer.hashicorp.com/terraform/install), then open a new terminal |
| `Unsupported Terraform Core version` | Your version is older than 1.11 | Install a newer version |
| `Module not installed` or `Required plugins are not installed` | This folder has not been initialised | Run `terraform init` in the folder |
| `Failed to query available provider packages` | No network, or a proxy blocks it | Check that `https://registry.terraform.io` opens |
| `Saved plan is stale` | The state changed after the plan was made | Make a new plan and review it again |
| `Error acquiring the state lock` | Another run is active, or one stopped suddenly | Find out who is running it. Use `force-unlock` only when you are sure that nobody is. |
| `Invalid use of ephemeral value` | An ephemeral value is used where it would be stored | This is expected in lab part 1. Restore `main.tf`. |

## Tests

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No valid credential sources found` | You ran `terraform plan` in a folder with a real provider | Use `terraform test`. It needs no account. |
| `Test assertion failed` | The condition is false | Read `error_message` above it, then the condition in the test file |
| Later tests show `skip` | An earlier test stopped with an error | Repair the first failure and run again |
| `Reference to undeclared resource` in a test | You renamed or removed a resource | Restore its name |
| `Missing expected failure` | A validation is missing or too generous | Add a `validation` block to the variable |
| Tests pass although a setting looks wrong | The tests do not cover it | Write a test. This is part of the assignment. |

## `gate.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Expecting value` or `codec can't decode` | You gave it the plan file itself | Convert it first: `terraform show -json one.tfplan > plan.json` |
| `this is not a Terraform plan` | The file is state, or other JSON | Make the JSON from a saved plan |
| `was approved but is not in the plan` | The address is spelled differently | Copy it from the output |

## In a real account

| Symptom | Check |
| --- | --- |
| `InsufficientS3BucketPolicyException` | The bucket policy must exist before the trail, and name the right trail |
| `Not authorized to perform sts:AssumeRoleWithWebIdentity` | Compare the exact `sub` with the trust policy. New repositories use the form with IDs. |
| `BucketNotEmpty` on destroy | `allow_destroy` was not applied before you ran destroy |
| No log files | Wait 15 minutes, then check `aws cloudtrail get-trail-status --name academy-week-08` |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove account IDs and names first, and never attach a state or plan file.
