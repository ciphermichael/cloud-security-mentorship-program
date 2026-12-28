# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Correct behaviour | 30 | Fewer than 10 acceptance checks pass | 10 of 10 | Also correct on unseen cases |
| Handling of bad input | 20 | Crashes, or reports a pass when it could not check | Errors are reported for each key, and the rest is still checked | Messages help the user to repair the data |
| Tests | 25 | Only normal cases, or tests that cannot fail | Limits, harmless cases and damaged input are covered | Each test has one clear purpose, and changes to the code would be caught |
| Code quality | 15 | Hard to follow, or broad `except` blocks | Small functions with clear names | A colleague could add a check without changing the rest |
| Communication | 10 | Limits missing | Purpose, exit codes and limits are clear | The advice on code 3 is well argued |

## Automatic fail

The work must be corrected and resubmitted if it:

- contains a real credential or a real inventory
- reports `PASS` for a value that it could not read
- changes `acceptance.py` to pass
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Change one comparison from `>` to `>=`. Which test fails?
- What happens if the file is empty except for its header? Is that a pass?
- Why does the tool take the date as an option?
- How would you read the keys from AWS instead, and which permissions would the tool need?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words.
