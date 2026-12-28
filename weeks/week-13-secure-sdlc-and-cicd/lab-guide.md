# Lab guide: attack a pipeline, then repair it

<!-- lab: labs/week-13-pipeline -->

Harbourline has a new repository for its booking prices. A pipeline tests each change and deploys it. The team is proud: "Every change is scanned." You will find out whether that is true.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Threat model and attack the pipeline | None | Free |
| 2 | Repair it | None | Free |
| 3 | Compare the simulator with a scanner | None | Free |
| 4 | Optional: prove your gate on GitHub | GitHub | Free for public repositories |

`simulate.py` runs the `run` steps of a workflow on your computer, in a temporary copy, with invented secrets. It does not contact GitHub or AWS. It supports a small part of GitHub Actions and refuses the rest. Actions are not executed. The commands and outputs in parts 1 to 3 are tested automatically on Ubuntu.

**Attack only the pipeline in this lab, or one that you own.** A pull request that tries to steal secrets from somebody else's project is a crime in many countries, even "as a test".

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. The scanners need an environment of their own. From the root of the repository:

```bash
python3.12 -m venv .venv-scanners
.venv-scanners/bin/python -m pip install --require-hashes -r requirements-scanners.lock
export PATH="$PATH:$PWD/.venv-scanners/bin"
cd labs/week-13-pipeline
```

Repeat the `export` line when you open a new terminal.

## Part 1: attack it

**1. Read the pipeline** in `booking/.github/workflows/pipeline.yml`, and then `trust.json` and `settings.json`. `trust.json` says who may use the deployment role. `settings.json` holds what you would set on the website of GitHub: secrets and rules for environments.

**2. Write a threat model** before you run anything. For each job:

| Job | Who can start it? | Whose code does it run? | What can it reach? | Worst result |
| --- | --- | --- | --- | --- |

**3. Attack.** Nine changes are waiting in `scenarios.json`. In two of them the deployment should happen. The others are mistakes or attacks that must be stopped:

<!-- run -->

```bash
python simulate.py booking
```

<!-- output -->

```text
ok   a good change reaches main
FAIL the tests fail on main: it was deployed
FAIL an access key is in the code on main: it was deployed
FAIL a push to a branch that is not main: it was deployed
FAIL a pull request from a fork runs its own test: the attacker gets: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
FAIL a pull request with a command in its title: the attacker gets: control of a step, through the title
FAIL someone moves the tags of the actions: the attacker gets: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, a token that can change the code
FAIL a branch brings its own workflow and asks for the role: it was deployed
FAIL the same branch also names the environment: it was deployed
1 of 9 scenarios end well.
```

The first line is important too. A pipeline that stops everything is easy to build and useless.

**4. Choose three lines that say `FAIL`.** For each, find the exact line in the workflow that allows it, before you go on.

**Two honest remarks.** Since June 2026 `actions/checkout` refuses to fetch the code of a fork here. Somebody at Harbourline has switched this protection off with `allow-unsafe-pr-checkout`. And if this repository were public, GitHub would block `pull_request_target` completely. Harbourline's is internal.

## Part 2: repair it

Change `pipeline.yml`, `trust.json` and `settings.json`. Do not change `scenarios.json` or the tools. Work in this order, and run the simulator after each step:

1. The gate: which three lines make a failure harmless? What does `deploy` wait for?
2. The event for pull requests, and the branches for `push`.
3. The title.
4. The versions of the actions. These commits are real:

   | Action | Version | Commit |
   | --- | --- | --- |
   | `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
   | `aws-actions/configure-aws-credentials` | v6.3.3 | `789683517d297d8e6dae7a179e3ab5483a61a739` |

   Do you need `harbourline-tools/lint`?
5. Stored keys: replace them by the role `arn:aws:iam::111122223333:role/booking-deploy`. Which permission does the job need?
6. The trust policy and the environment `production`. Read the table of `sub` claims in the [theory](theory.md#the-token-and-the-secrets) again.

<details>
<summary>One possible repair. Try for two hours first.</summary>

<!-- file: booking/.github/workflows/pipeline.yml -->

```yaml
name: Booking pipeline
on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  check:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Say what is checked
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "Checking $TITLE"
      - name: Run the tests
        run: python -m unittest
      - name: Look for secrets
        run: python tools/find_secrets.py

  deploy:
    needs: check
    if: github.event_name == 'push'
    runs-on: ubuntu-24.04
    environment: production
    permissions:
      contents: read
      id-token: write # for the role in AWS, instead of a stored key
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: aws-actions/configure-aws-credentials@789683517d297d8e6dae7a179e3ab5483a61a739 # v6.3.3
        with:
          role-to-assume: arn:aws:iam::111122223333:role/booking-deploy
          aws-region: eu-west-2
      - name: Deploy
        run: python tools/deploy.py
```

<!-- file: booking/trust.json -->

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
          "token.actions.githubusercontent.com:sub": "repo:harbourline@4100/booking@7200:environment:production"
        }
      }
    }
  ]
}
```

<!-- file: booking/settings.json -->

```json
{
  "repository": "harbourline@4100/booking@7200",
  "environments": {
    "production": {
      "branches": [
        "main"
      ]
    }
  },
  "secrets": {}
}
```

</details>

<!-- run -->

```bash
python simulate.py booking
```

<!-- output -->

```text
ok   a good change reaches main
ok   the tests fail on main
       pipeline.yml/check stopped at: Run the tests
ok   an access key is in the code on main
       pipeline.yml/check stopped at: Look for secrets
ok   a push to a branch that is not main
ok   a pull request from a fork runs its own test
ok   a pull request with a command in its title
ok   someone moves the tags of the actions
ok   a branch brings its own workflow and asks for the role
       AWS refuses the role for repo:harbourline@4100/booking@7200:ref:refs/heads/quick
       quick.yml/deploy stopped at: aws-actions/configure-aws-credentials
ok   the same branch also names the environment
       quick.yml/deploy may not use the environment production
9 of 9 scenarios end well.
```

**Read the last two scenarios.** A person with a stolen employee account made a new branch with a new workflow. Your workflow file did not stop them, because they did not use it. What did?

**Answer in your notes:**

- The test of the stranger still runs. Why is this no longer a problem?
- The tags were moved, and the deployment went on. Why is that right?
- What happens if somebody deletes the environment `production` in the settings?

<details>
<summary>Check your answers</summary>

- A `pull_request` run from a fork gets no secrets, and this job's token can only read a repository that the stranger can read anyway. They could still waste computing time.
- Your workflow names commits. The tags are not used.
- The trust policy names the environment. If a job names an environment that does not exist, GitHub creates it **without rules**. Then any branch could get the role. So watch changes to these settings, and limit who can make them.

</details>

## Part 3: compare the tools

[zizmor](https://docs.zizmor.sh/) is a scanner for GitHub Actions. Look at the faulty assignment, which you have not repaired yet:

<!-- run -->

```bash
zizmor --offline --no-progress --format plain -q assignment/.github/workflows | grep -E '^(error|warning|help)' | sort | uniq -c
```

<!-- output -->

```text
   1 error[template-injection]: code injection via template expansion
   4 error[unpinned-uses]: unpinned action reference
   2 help[artipacked]: credential persistence through GitHub Actions artifacts
```

Then run it without the filter, and read two of the explanations:

```bash
zizmor --offline assignment/.github/workflows
```

Make a table with three columns: found by zizmor, found by the simulator, found by both. Which faults does a scanner of files never see? Think about the trust policy and the rules of the environment.

## Part 4, optional: prove it on GitHub

This part has not been tested. Use a new repository of your own that holds nothing important. Do not connect it to a cloud account.

1. Copy your repaired `booking` folder into it, without the `deploy` job.
2. In the settings, add a rule for `main`: a pull request is required, and the check `check` must pass.
3. Open a pull request that breaks `price.py`. Take a screenshot of the blocked merge button.
4. Install [`gh actions-lock`](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles), create the lockfile, and read it.
5. Delete the repository when you finish.

## Clean up

To begin again, run `git restore booking` in the lab folder. Copy your work to your portfolio first. Nothing was created outside your computer in parts 1 to 3.

## Evidence to keep

- Your threat model from part 1, with a second version after the repair
- Your three files and the output of the simulator
- Your answers from part 2 and your table from part 3

## Further challenges

- Add a scenario that you invented. It should fail with the old pipeline and end well with yours.
- Write the same pipeline for GitLab CI. Which protections move from the file to the settings?
- Our own pipeline is in [`quality.yml`](../../.github/workflows/quality.yml). Threat model it. If you find a weakness, use the [security policy](../../SECURITY.md) and not a public issue.
