# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A hunt returns zero rows. The table has no events for three of the fourteen days. What is the result?

- A. Found
- B. Nothing found
- C. Not assessed
- D. The environment is safe

**2.** Which is the best question for a hunt?

- A. Are we hacked?
- B. Is this address in our logs?
- C. In the last 30 days, did a new application get permission to read mail?
- D. How many events do we have?

**3.** A user agreed that a malicious application may read their mail. You reset their password. What happens?

- A. The application loses access
- B. The application can keep its access until the permission is removed
- C. The mail is deleted
- D. MFA stops the application

**4.** What does a technique in ATT&CK describe?

- A. A product that attackers use
- B. How an attacker reaches an aim
- C. A weakness in software
- D. A group of attackers

**5.** Your chart shows a green square for "Disable or Modify Cloud Log". What does it prove?

- A. The technique is blocked
- B. At least one rule was mapped to it
- C. Nobody has used it against you
- D. All logs are on

## Short answers

**6.** Why is behaviour a better thing to hunt for than addresses?

**7.** Why is a shared snapshot so hard to follow?

## Scenarios

**8.** During a hunt you see that an attacker's application signed in twenty minutes ago. What do you do in the next ten minutes, and what do you not do?

**9.** A manager writes in a report, "The hunt found no evidence of data theft." Reads of files were never logged. Correct the sentence.

## Troubleshooting

**10.** Your hunt for `ModifySnapshotAttribute` returns nothing, and you expected at least the monthly share with the dev account. Name three things to check.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** The logs could not have shown it on three days. Report the gap.
2. **C.** It has a behaviour, a period and a source. An address alone is quickly out of date.
3. **B.** The permission belongs to the application and not to the password. Remove the consent, and end the sessions.
4. **B.** The aim is the tactic.
5. **B.** The rule may be off, wrong or very narrow. A chart shows intention, and tests show ability.
6. Addresses, domains and file names can be changed in minutes. Ways of working change slowly, so the same hunt finds other attackers too.
7. The copy is made in the other account. Your logs show only that the snapshot was shared, not what was done with it. You must assume that the data was taken.
8. Tell the person who leads incidents, by a route that the attacker cannot read, and give the evidence and time. Save your queries and results. Do not disable things on your own, do not delete anything, and do not write about it in a mailbox or chat that may be compromised.
9. A model answer: "We could not check whether data was taken, because reading of files is not recorded. The attacker had an identity that was allowed to read them, so we should assume that it is possible."
10. Whether the table has events in that period, and from that region. Whether the event name is spelled exactly, because `==` compares capital letters too. Whether a filter removed the row, for example a field in `RequestParameters` that is somewhere else. Run the query one line at a time.

</details>
