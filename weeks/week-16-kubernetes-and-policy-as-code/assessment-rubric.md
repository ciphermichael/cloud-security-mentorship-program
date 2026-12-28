# Assessment rubric

The assignment is marked out of 100. **You pass with 70, provided you score at least half marks in each category and make none of the automatic-fail errors.**

| Category | Marks | Below standard | Pass | Strong |
| --- | --- | --- | --- | --- |
| Policies and tests | 35 | Refuses only the given files | All cases end well in both gates, with tests of your own | Finds a new hole, and says what the policy cannot see |
| Hardened portal | 30 | Runs, but with old rights | All checks pass, and each right has a reason | Also limits what the nightly copy and the release account can do |
| Terraform | 15 | Lists what the scanner says | Three faults found by a rule and repaired, with a decision for each finding | Refuses what cannot be checked, and tests this |
| Advice | 20 | A list of settings | Clear risks, the place of each rule, and what is open | The IT lead knows what to ask the supplier at the next release |

## Automatic fail

The work must be corrected and resubmitted if it:

- was applied to a cluster or an account that is not the learner's own
- leaves a binding to `cluster-admin`, or a container that owns the server
- claims that checks passed which were not run
- changes `checks.json`, the cases or the check tools to pass
- contains a real secret, a real kubeconfig or real patient data
- cannot be explained by the learner

Submissions without Docker can pass, if they say so and explain what they expect.

## Explaining your work

A mentor asks three questions, chosen from these or similar ones. Self-paced learners should answer them aloud and record themselves.

- Show me a request that your admission policy refuses. Now find one that it should refuse and does not.
- Why is it not enough to correct the file with the rights and apply it?
- The network rule is there, and the visitor still gets a connection. What do you check?
- Which of your rules would you begin with `Warn` in a cluster with forty teams, and when do you switch it to `Deny`?

If the answers show that the work was copied without being understood, it does not pass, whatever the score.

## Evidence for the lab

The lab is marked separately as complete or incomplete. It is complete when all the items under "Evidence to keep" are present and the notes answer each question in the learner's own words. A learner without Docker can complete it with parts 1 and 2 and written answers for the rest.
