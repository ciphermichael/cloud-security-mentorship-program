# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** You replace the security groups of a server with an empty quarantine group. An attacker has an open, tracked connection. What happens?

- A. It is cut at once
- B. It can continue until it times out
- C. The server stops
- D. AWS asks for an approval

**2.** An access key is misused. What do you do with it first?

- A. Delete it
- B. Set it to `Inactive`
- C. Rename the user
- D. Wait for the review

**3.** When may containment come before evidence?

- A. Never
- B. When the script is faster that way
- C. When harm is happening now, and a person decides it
- D. When the server is not important

**4.** Who should approve the isolation of a production server?

- A. The person who asks for it
- B. The playbook
- C. Another person who has the authority and knows the effect on the business
- D. Nobody, because time is short

**5.** Your playbook runs twice on the same server. What is the danger?

- A. Two snapshots cost too much
- B. The second run saves the quarantine group as the original state
- C. The server is isolated twice as strongly
- D. The approval becomes invalid

## Short answers

**6.** Why should the audit log have a line before the change and not only after it?

**7.** You revoke the older sessions of a role. Who else notices, and what does it not stop?

## Scenarios

**8.** You know of one stolen account. A colleague wants to disable it at once. What do you ask first?

**9.** The review says, "Ben was careless with his password." Write a better finding, with an action.

## Troubleshooting

**10.** The playbook reports "contained", but the flow logs still show traffic from the server to an unknown address. Name three possible reasons.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** Security groups remember tracked connections. Check the flow logs, and consider a network ACL.
2. **B.** It stops new use, you keep the history, and you can go back if it was a mistake.
3. **C.** For example, when files are being deleted. The decision goes into the log.
4. **C.** The person who asks sees the threat. The person who approves must also see the cost.
5. **B.** Then the rollback "restores" the quarantine. Never replace the first note.
6. If the playbook stops during the change, only the first line shows that something may have changed. Without it, the log looks as if nothing was tried.
7. Honest users and systems with the role must get new credentials, and some may fail for a short time. It does not stop new sessions, so the way in must be closed as well.
8. Which other ways in do we know of? Is harm happening through this account now? Have we saved its sign-ins, methods and permissions? If there is harm now, disable it. If not, close all the doors together.
9. A model answer: "A stolen password and one accepted MFA prompt were enough to create a key, and nobody was told. Action: require phishing-resistant MFA for administrators. Owner: Ana. By 31 January. Test: an administrator tries to sign in with a prompt and is refused."
10. The connection existed before and is tracked. The quarantine group allows outgoing traffic. The server has a second network interface with another group. The flow logs are also delivered with a delay, so compare the times.

</details>
