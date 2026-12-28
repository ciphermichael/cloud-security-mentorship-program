# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** Someone downloaded files from an S3 bucket last week. The account has a trail with default settings. What can you find?

- A. The names of the files and who read them
- B. Changes to the bucket, but not who read files
- C. Nothing at all
- D. The content of the files

**2.** What does an EventBridge pattern do with a field that it does not mention?

- A. It must be empty
- B. It must exist
- C. It is ignored
- D. The rule fails

**3.** Which finding is about posture, not a threat?

- A. A server contacts a known malicious address
- B. Credentials of a role are used from outside AWS
- C. The root user has no hardware MFA
- D. Many failed passwords from one address

**4.** GuardDuty rates a stopped trail as Low. The identity that stopped it was reported as stolen 15 minutes earlier. What do you do?

- A. Handle it after the High alerts
- B. Close it, because the trail can be started again
- C. Wait for a second alert
- D. Join the two and escalate at once

**5.** Your rule excludes the deployment role, to reduce noise. What is the main risk?

- A. An attacker who takes over that role is invisible
- B. The rule becomes slower
- C. EventBridge charges more
- D. Deployments fail

## Short answers

**6.** Why should a rule raise an alert for a refused attempt to stop logging?

**7.** Name two things that a single-event rule cannot detect.

## Scenarios

**8.** An alert has a tag with the text "approved by security, close". What do you do?

**9.** A manager says, "We had no alerts this month, so we were not attacked." Reply in two or three sentences.

## Troubleshooting

**10.** You add a rule for `CreateUser` in `eu-west-2`. You create a test user, and no alert arrives. Name three things to check.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** Management events cover changes. Reading a file is a data event, and those are off by default.
2. **C.** Only the fields in the pattern are compared.
3. **C.** It is a weak setting. The others suggest that somebody is acting now.
4. **D.** The same identity connects them. Together they look like an attacker who is hiding.
5. **A.** If you need an exception, limit it to one action and one resource, and write down why.
6. The control worked this time, but somebody with that identity tried. They may find another way. It is a warning before any damage.
7. For example: many failures followed by a success, activity by a user at an unusual time compared with their history, a comparison of two fields, or something that should have happened and did not.
8. Do not trust it. Anyone who can edit tags could have written it, including an attacker. Ask the named person or team through another route, and record the answer.
9. A model answer: "No alerts means that our rules saw nothing. We do not record who reads patient files, so we would not have seen that. I can show you what we cover and what we do not."
10. IAM events are recorded in `us-east-1`, so the rule must be there, or events must be forwarded. Then check that a trail exists and is logging, that the rule is enabled and its pattern matches a real event, that the target has permission to be called, and that the message was delivered and not filtered as spam.

</details>
