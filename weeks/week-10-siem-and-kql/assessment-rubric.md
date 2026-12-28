# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Rules | 35 | Fewer than two ready, or constraints broken | All three ready, and constraints met | Also correct on unseen days, and easy to read |
| Tuning notes | 25 | No numbers | Before and after, with a reason for each change | Compares alternatives, and explains the cost of the choice |
| Pipeline design | 20 | Sends everything, or gives no reasons | Reason, cost and period for each source | Notices silence, and limits who can read what |
| Evidence and honesty | 10 | Claims that the rules are proven | States the limits of the test | Says what would be needed to trust them |
| Communication | 10 | The IT lead cannot act on it | Clear and practical | Explains false alarms without blaming anyone |

## Automatic fail

The work must be corrected and resubmitted if it:

- excludes a whole role, person or address
- detects only the exact address or account in the test
- changes the data, `truth.json` or `test_rules.py` to pass
- claims that a rule has been run in Sentinel when it has not
- contains real log data or personal data
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Why did the first rule never make a sound?
- Read this query aloud, line by line. What does each line pass on?
- What happens to your rule if the logs arrive two hours late?
- The IT lead wants no false alarms at all. What do you say?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. Part 4 is optional and does not affect the mark.
