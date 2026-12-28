# Getting started

This takes about an hour. At the end you will have run your first security assessment.

## 1. Check that you are ready

Read the [prerequisites](prerequisites.md), then set up your computer with the [lab environment guide](lab-environment-setup.md).

## 2. Get the academy

```bash
git clone https://github.com/ciphermichael/cloud-security-mentorship-program.git
cd cloud-security-mentorship-program
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e shared/python -e projects/02-aws-iam-assessment
```

## 3. Run something real

```bash
iam-assessment assess projects/02-aws-iam-assessment/data/harbourline-snapshot.json
```

You should see a list of findings for a fictional company, and the word `INCOMPLETE` near the top. Nothing was sent anywhere, and no cloud account was used. In week 5 you will learn why that word matters.

## 4. Create your portfolio repository

Keep your own work in a separate repository, not in a fork of this one:

1. Create a repository on GitHub, for example `cloud-security-portfolio`.
2. Copy the [progress tracker](../templates/progress-tracker.md) into it.
3. Add a folder for each week.

Never commit credentials, account snapshots or reports from a real account.

## 5. Plan your time

Choose your weekly hours and put them in your calendar. Three sessions of three to four hours work better than one long day.

## 6. Begin

| If you are | Start with |
| --- | --- |
| New to the field | [Phase 1](../curriculum/phase-01-foundations/README.md). It is still being rebuilt. The prerequisites page suggests what to study now. |
| Comfortable with the foundations | [Week 5](../weeks/week-05-identity-and-access/README.md) |
| A mentor | [Instructor guides](../instructor/README.md) |

## Getting help

1. Read the week's troubleshooting page.
2. Reduce the problem to the smallest command that fails.
3. Search the [issues](https://github.com/ciphermichael/cloud-security-mentorship-program/issues).
4. Open an issue with the command, the full error and what you tried. Remove account details first.
