# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Threat model | 25 | A list of general risks | Answers the three questions, with a marked boundary and five ordered threats | Finds a way through the settings, and not only through the files |
| Repaired pipeline | 35 | Scenarios fail, or the good change is blocked too | All eight end well, with least privilege and fixed versions | Simple to read, with fewer actions than before |
| Proof | 20 | "It is green" | Two own scenarios that fail before and end well after | They test an assumption that nobody had written down |
| Advice | 20 | Repeats the tool's output | Clear answer, gates with owners, settings, limits | A director can decide with it, and a developer can work with it |

## Automatic fail

The work must be corrected and resubmitted if it:

- keeps a stored cloud key, or gives the role to every branch
- hides a failure, for example with `|| true` or `continue-on-error`
- runs a stranger's code with secrets
- changes `simulate.py`, `scenarios.json`, the tools or the tests to pass
- describes a test against a pipeline that the learner does not own
- contains a real secret
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Show me the line that would do the most damage if it were removed.
- A colleague needs a secret in the check job. What do you say?
- How do you know that this commit really belongs to that action?
- The gate blocks an urgent repair at night. What happens now?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words.
