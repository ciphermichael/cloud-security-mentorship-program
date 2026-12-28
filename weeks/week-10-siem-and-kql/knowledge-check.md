# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A sign-in from an unknown address has the result `50074`. What does it mean?

- A. The user name does not exist
- B. The password was wrong
- C. The password was right, and MFA is still needed
- D. The sign-in succeeded

**2.** A rule runs every 5 minutes and looks back 5 minutes. Events arrive 10 minutes late. What happens?

- A. The rule sees each event twice
- B. The rule never sees them, and shows no error
- C. The rule waits for them
- D. Sentinel sends a warning

**3.** What does `dcount(UserPrincipalName)` give?

- A. The number of rows
- B. The number of different users
- C. The number of failed users
- D. A list of users

**4.** Your rule for password sprays alerts on one user whose telephone has an old password. What is the best change?

- A. Raise the threshold until it stops
- B. Exclude the office address
- C. Count different users for each address, not failures
- D. Turn the rule off

**5.** What does "precision" tell you?

- A. How many of the alerts were real attacks
- B. How many of the attacks were caught
- C. How fast the rule runs
- D. How exact the timestamps are

## Short answers

**6.** Why should you always write `kind=` in a join?

**7.** What does this return, and what is wrong with it as a rule? `SigninLogs | where ResultType == 0`

## Scenarios

**8.** A colleague maps one rule to T1110 and reports, "Brute force is covered." What do you say?

**9.** The bill for the SIEM has doubled, because all network flows are now sent there. No rule uses them. What do you suggest?

## Troubleshooting

**10.** A rule for AWS events found something most weeks. It has been quiet for ten days. What do you check, and in what order?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** From an unknown address, this means that somebody has the password. Reset it, and check what else that address did.
2. **B.** When the events arrive they are already too old for the window. Look further back, and use `ingestion_time()` to avoid repeats.
3. **B.** In the real service the number is an estimate when there are very many values.
4. **C.** It asks a better question. A higher threshold also hides small attacks, and excluding the office hides an attacker inside it.
5. **A.** How many attacks were caught is called recall. You need both.
6. The default, `innerunique`, keeps only one row for each key from the left side. Events can disappear from the result without an error.
7. It should return nothing useful, because `ResultType` is text. The value must be `"0"`. Also, successful sign-ins are normal, so without another condition it would alert on everyone.
8. One rule finds one form of the technique with one threshold. Ask what it catches, what it misses, and when it was last tested. Say "we detect fast sprays from one address", not "covered".
9. Move them to cheap storage that can be searched after an incident, and keep a short period in the SIEM only if a rule needs it. Decide source by source, starting from the questions you must answer.
10. First whether AWS events still arrive at all: look at the newest `TimeGenerated` and the count for each day. Then the connector and its permissions, then whether the trail is still running. Then whether the rule is enabled or fails with an error, and whether somebody changed it. Only after that conclude that nothing happened.

</details>
