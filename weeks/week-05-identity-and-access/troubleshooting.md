# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Setup

| Symptom | Cause | Fix |
| --- | --- | --- |
| `python3.12: command not found` | Python 3.12 is not installed | Follow the [lab environment guide](../../docs/lab-environment-setup.md) |
| `iam-assessment: command not found` | The virtual environment is not active | Run `source .venv/bin/activate` from the repository root |
| `No module named 'academy_common'` | The shared package is not installed | Repeat the last `pip install` command in the lab setup |
| `do not match the hashes` | A download was altered or the lock file is out of date | Pull the latest changes and try again. Do not remove `--require-hashes`. |

## Policy evaluation

| Symptom | Cause | Fix |
| --- | --- | --- |
| `error: Expecting ',' delimiter` | The JSON is not valid | Run `python -m json.tool booking-api/identity.json` to find the line |
| `a statement needs exactly one of Action and NotAction` | A statement has both or neither | Split it into two statements |
| `unsupported condition operator` | The model does not cover that operator | Use an operator listed in `evaluate.py`, or add one as a challenge |
| R3 stays wrong | The policy names the table but not its index | Add the index ARN |
| D3 or D4 stays wrong with `explicit deny in scp` | The region limit also blocks IAM | See "Region limits need an exemption" in the [theory](theory.md) |

## Assessment tool

| Symptom | Cause | Fix |
| --- | --- | --- |
| Exit code 1 | A finding at or above `--fail-on` exists | Expected for the sample account |
| Exit code 3 | No serious failure, but some checks could not run | Find the `NOT_ASSESSED` and `ERROR` lines |
| `File exists` | The output file is already there | Choose another name, or add `--force` |
| `not a valid IAM snapshot` | The file came from another tool or was cut short | Collect it again |

## Live lab

Begin with these two commands. They show which identity you are and which profile is used:

```bash
aws sts get-caller-identity
aws configure list
```

| Symptom | Cause | Fix |
| --- | --- | --- |
| `AccessDenied` on `AssumeRole` | You signed in without MFA, or `learner_arn` is another user | Check `mfa_serial` in the profile and compare the ARN |
| `cannot identify the AWS account` | The credentials are missing or expired | Sign in again, then repeat the first command above |
| `ServiceQuotaExceededException` when creating the analyzer | The region already has an analyzer of this type | Apply with `-var 'create_analyzer=false'` |
| A user you just created is missing | AWS reuses a credential report for up to four hours | Wait, then collect again |
| `terraform destroy` finds nothing | You are in a different folder, or the state file was removed | Return to the `terraform` folder. If the state is lost, delete the role and analyzer by hand. |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove account IDs, user names and ARNs first.
