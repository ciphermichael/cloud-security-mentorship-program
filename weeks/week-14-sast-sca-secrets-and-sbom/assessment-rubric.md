# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Rule and tests | 25 | Finds a word and not a fault | Taint rule with tests for good and bad code | Short, and the learner can name what it misses |
| Repairs | 25 | Hides the finding | Faults are repaired at their cause, including those that the rule misses | A small, reusable check, and safe defaults |
| Triage | 25 | "Low risk" without a reason | Each decision has a status, reason and evidence that fit the code | Shows how a repair in the code changes a decision about a package |
| Pipeline and SBOM | 10 | The gate can be passed when a tool fails | Runs in the right order, with fixed versions, and fails safely | Says what the SBOM does not contain |
| Report | 15 | Copies the tool's output | Answer, conditions, accepted risks and limits | The IT lead could decide in five minutes |

## Automatic fail

The work must be corrected and resubmitted if it:

- uses `nosemgrep`, an empty rule or a changed gate to pass
- accepts a vulnerability that attackers use now
- calls a finding "not affected" when the code shows the opposite
- says that the program is secure because the scan is green
- contains a real secret or real patient data
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Show me code that your rule reports, although it is safe.
- Which decision would you change first if the program began to follow redirects?
- The EPSS value is 0.003. Why did you repair it anyway?
- What would you say if the supplier asks for an exception without an end?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words.
