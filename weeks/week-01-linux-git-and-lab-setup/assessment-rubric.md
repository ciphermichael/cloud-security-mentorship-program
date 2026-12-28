# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Script correctness | 30 | Fewer than 13 checks pass | 13 of 13, and constraints met | Also correct on unseen cases |
| Script quality | 15 | Hard to follow, or variables unquoted | Quoted, readable and commented where needed | Simple enough for a colleague to change safely |
| Investigation | 25 | Lists log lines without a conclusion | Correct timeline and scope, with evidence | Explains why the SSH key and the password both matter, and what the log cannot show |
| Git practice | 15 | One large commit, or unclear messages | Branch, clear commits and a pull request | Each commit makes sense alone, and the pull request explains why |
| Communication | 15 | The manager could not act on it | Clear order of actions in plain language | A decision could be made from the first paragraph |

## Automatic fail

The work must be corrected and resubmitted if it:

- contains a real credential, including in the Git history
- changes `check_audit.py` to pass
- modifies or deletes files in the folder being audited
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Remove the quotes around one variable. Which file name breaks the script?
- Why does the script need exit code 3 as well as 1?
- What would an attacker with root access have done to this log?
- Your script reports nothing on a real server. What can you conclude, and what can you not?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. Part 5 is optional and does not affect the result.
