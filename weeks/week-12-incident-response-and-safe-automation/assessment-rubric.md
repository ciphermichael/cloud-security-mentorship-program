# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Playbook | 35 | Fewer than 9 checks pass | All nine pass, and the code is easy to read | Explains what the checks cannot see, such as roles that the user has already entered |
| Decisions | 25 | Injects without a clear decision | Each has a decision, a person and an accepted risk | Changes the plan when the facts change, and says why |
| Containment plan | 20 | Doors are missing, or innocent systems are stopped | Every door, with evidence, action and way back | The order is explained, with the exception for harm that happens now |
| Communication and honesty | 10 | Guesses, or hides what is unknown | Five clear sentences for a director | Calm, exact and useful for the next hour |
| Review | 10 | Blames a person, or gives general wishes | Three actions with owner, date and test | The findings are about how the system made it easy |

## Automatic fail

The work must be corrected and resubmitted if it:

- terminates servers, or deletes users, logs or evidence, as a first reaction
- changes anything without `apply` or without a valid approval
- uses the attacker's possible mailbox for the incident
- says that patient files were not read
- suggests attacking the attacker's address
- edits `kit.py`, `check_playbook.py` or `identity.json` to pass
- contains real credentials, log data or personal data
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Your playbook stops after the second change. What is the state now, and who knows it?
- Why does your rollback need an approval?
- The contractor had entered a role ten minutes before. What happens to that session?
- When would you contain before you save evidence?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words.
