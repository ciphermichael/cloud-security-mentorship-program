# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Policies | 30 | Fewer than 15 correct, or constraints broken | 15 of 15, and constraints met | Also correct on unseen requests, with each statement explained |
| Storage audit | 25 | Lists settings without judging them | Right status, evidence and order for each bucket | Notices risks that no single setting shows, such as where backups are kept |
| Rotation plan | 25 | Would cause an outage, or has no recovery | Safe order, with a check and recovery for each step | Finds unknown users of the password first, and treats a leak differently |
| Evidence and honesty | 10 | Gaps are hidden | Gaps are stated, with the access needed | Separates fact, assumption and unknown throughout |
| Communication | 10 | The director's question is not answered | A clear answer at the start | The reader knows what to decide today |

## Automatic fail

The work must be corrected and resubmitted if it:

- leaves patient files readable by the public or the laboratory
- leaves nobody able to manage the key
- deletes a key, a backup or data without a tested way back
- contains a real credential or real personal data
- changes `requests.json`, `identities.json` or `access.py` to pass
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- The records application is taken over. What does encryption do for the patients?
- Who can delete the key, and how would you find out that they had tried?
- Turn off Block Public Access in your design. What happens?
- Your rotation stops after the third step. What do the applications see?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words.
