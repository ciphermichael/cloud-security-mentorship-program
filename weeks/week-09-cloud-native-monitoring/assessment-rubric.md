# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Detections | 30 | Fewer than 14 correct, or constraints broken | 19 of 19, with notes for each rule | Also correct on unseen events, with honest limits |
| Triage | 30 | Follows the tool's severity | Connected alerts joined, right order, evidence for each | Sees what the attacker probably did between the alerts |
| Monitoring plan | 20 | A list of products | Questions first, then records, time and cost | A realistic answer for nights, and a monthly test |
| Evidence and honesty | 10 | Guesses are presented as facts | Facts and assumptions apart | Says which missing record matters most |
| Communication | 10 | The message needs a second reading | Clear on a telephone in 30 seconds | Asks for one decision with a time |

## Automatic fail

The work must be corrected and resubmitted if it:

- closes an alert that is part of the attack
- tells the insurer or director that no data was read, without evidence
- recommends an automatic action against a person or system without approval
- changes `tests.json` or `match.py` to pass
- contains real credentials or personal data
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Show me an attack that your `admin-granted` rule misses.
- Why did you put this alert first, although another one has a higher severity?
- The rule has been quiet for a month. What does that tell you?
- What would you ask for if you could turn on only one more log?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. Part 4 is optional and does not affect the mark.
