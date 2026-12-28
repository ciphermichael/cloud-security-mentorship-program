# Assignment: the website of Larkfield

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** publishes its opening hours from a repository. After the incident in December the director asks, "Could someone change our website, or get into AWS, through this pipeline?" The files are in `labs/week-13-pipeline/assignment`:

```bash
cd labs/week-13-pipeline
python simulate.py assignment
```

All names, secrets and accounts are invented.

## 1. Threat model

Write one page **before** you change anything:

- A drawing with the people, the jobs, the secrets and the role, and with the trust boundary marked
- The three questions for each workflow: who can start it, what does it run, what can it reach?
- Five threats, ordered by risk, each with one sentence of reasoning

## 2. Repair

Change the workflows, `trust.json` and `settings.json`, until all eight scenarios end well.

### Constraints

- Do not change `simulate.py`, `scenarios.json`, the tools or the tests.
- The role remains `arn:aws:iam::777788889999:role/website-publish`.
- Only `main` publishes. Use no stored keys and no action that you cannot justify.
- Each job has only the permissions that it needs.
- `zizmor --offline` reports no findings. If you ignore one, say why in a comment.

## 3. Two scenarios of your own

Add two scenarios to a copy of `scenarios.json`. One is an honest mistake, and one is an attack. Both must fail with the old pipeline and end well with yours.

## 4. Proof and advice

Write one page for the director and the developer:

1. The answer to the question: before and after
2. A table with each gate: what it stops, how you proved it, who may make an exception, and for how long
3. The settings outside the file that must be right, and who checks them
4. What the simulator cannot show
5. Half a page: what would change if Larkfield moved to GitLab CI?

## Submission

Add a folder named `week-13` to your portfolio repository, on a branch with a pull request:

```text
week-13/
├── threat-model.md
├── repaired/
├── my-scenarios.json
├── output.txt
└── advice.md
```

Do not put the workflows in `.github/workflows` of your portfolio, or GitHub will run them.

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. AI tools often propose tags instead of commits, and sometimes invent commits, so check each one on GitHub. You must be able to explain every line without help.

## Acceptance criteria

- `simulate.py` reports that 8 of 8 scenarios end well
- The threat model was written first, and its order makes sense
- Your own scenarios show a difference between old and new
- The advice names the settings that no file can protect
