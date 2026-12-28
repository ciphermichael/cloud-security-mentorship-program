# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Baseline | 30 | Fewer than nine tests pass, or constraints broken | All nine pass, and constraints met | Also finds faults that the tests miss, and adds tests for them |
| Plan review | 25 | Approves a loss of data or logging | Right decision, risk and evidence for every line | Offers a safer way to reach each goal |
| State and deployment design | 25 | One role does everything, or state is ignored | Separate roles, protected state, approval and recovery | Deals with secrets in state and with unreviewed code in plans |
| Evidence and honesty | 10 | Claims more than the tests show | Limits are stated | Says how each limit would be tested, and at what cost |
| Communication | 10 | The decision is hard to find | A clear decision first | The colleague knows what to do next, and stays willing to ask for a review |

## Automatic fail

The work must be corrected and resubmitted if it:

- lets a pull request change an account
- approves the replacement of the database without a tested backup
- contains a credential, a state file or a plan file
- changes the tests to pass
- claims a deployment that did not happen
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Someone opens a pull request that prints every secret it can find. What do they get?
- You are the administrator of the production account and want to hide something. What do you try?
- A test passes, and the apply fails. How is that possible?
- Why is the exact `sub` better than a wildcard for the whole organisation?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. Part 4 is optional and does not affect the mark.
