# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Policy correctness | 25 | Fewer than 10 correct, or `*` used to get there | 10 of 10, and constraints met | Also correct on unseen requests |
| Security reasoning | 25 | Repeats the tool's list | Ranks by reach and impact, and finds the role chain | Challenges a severity with evidence and explains how findings combine |
| Remediation | 20 | Generic advice | Specific fixes with owner, order and rollback | Also covers dependencies, testing and how to prevent a repeat |
| Evidence and honesty | 15 | Claims without evidence, or hides gaps | Every risk is linked to evidence and gaps are stated | Separates fact, assumption and unknown throughout |
| Communication | 15 | The reader cannot tell what to do | Clear to a technical reader who is new to IAM | A decision could be made from the summary alone |

## Automatic fail

The work must be corrected and resubmitted if it:

- contains a real credential or real account data
- changes `requests.json` or `evaluate.py` to pass
- recommends an action that would lock administrators out, without a recovery path
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Remove one condition from your policy. What could the pipeline now do?
- Why does the SCP not grant anything?
- What would you check before deactivating the `ci-deploy` key?
- How would the evaluation change if the bucket had its own policy?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words.
