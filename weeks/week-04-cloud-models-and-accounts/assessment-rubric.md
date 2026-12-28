# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Design | 25 | Problems remain, or accounts without a purpose | No problems, and every account is justified | Simple enough for six people, with room to grow |
| Security reasoning | 25 | Repeats general advice | Explains the blast radius and what an attacker could still do | Finds a weakness in the learner's own design and deals with it |
| Responsibility | 20 | Provider and customer tasks confused | Correct for both choices, with a named team | Explains what each "shared" item means in practice |
| Change planning | 15 | No order, or no way back | Sensible order, tests and rollback | Protects evidence and access before changing anything |
| Communication | 15 | The director could not use the answer | Honest and clear, within the limit | Gives one decision that the director needs to make |

## Automatic fail

The work must be corrected and resubmitted if it:

- places a workload in the management account
- would lock all administrators out, with no recovery route
- contains real account data or personal data
- changes `requirements.json` or `check_org.py` to pass
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Remove one account from your design. What becomes worse, and what becomes easier?
- Who can delete Larkfield's logs in your design?
- Why does giving a role at a Google Cloud folder differ from attaching an SCP to an OU?
- The research lead needs a copy of patient records for a project. What do you say?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. Part 4 is optional and does not affect the result.
