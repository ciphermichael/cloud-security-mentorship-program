# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Network design | 30 | Fewer than 18 correct, or constraints broken | 18 of 18, and constraints met | Also correct on unseen connections |
| Attack path and risks | 25 | Lists open ports without a path | A path that works, with the rule for each step | Ranks faults by what they lead to, and finds the earliest place to break the path |
| Change plan | 15 | No order, or would stop clinics working | Safe order, with tests and rollback | Uses evidence, such as flow logs, before closing something |
| Storage and Azure decisions | 20 | Features listed without a choice | Clear choice with trade-offs, and correct priorities | Says when the choice would be wrong, and limits the endpoint |
| Communication | 10 | The answer to the question is hard to find | Answered at the start, in plain language | The IT lead could brief the director from it |

## Automatic fail

The work must be corrected and resubmitted if it:

- leaves patient records reachable from the internet or the file transfer server
- changes `requests.json` or `reach.py` to pass
- includes scans of a system the learner is not authorised to test
- contains real addresses, account data or personal data
- cannot be explained by the learner

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- The file transfer server is taken over tonight. What can the attacker still do in your design?
- Why does the records database need no outbound rule to answer a query?
- What would a scan from the internet show before and after your change?
- Someone needs to sign in to a database for support. How do you allow it?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. Part 5 is optional and does not affect the result.
