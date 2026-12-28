# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** What is a trust boundary?

- A. The wall of the data centre
- B. A line where one side has no reason to believe the other
- C. The border between two countries
- D. Every arrow in a diagram

**2.** Which sentence is the best threat?

- A. "XSS"
- B. "The system could be hacked"
- C. "A visitor puts a script into the comment field, and it reads the session of the next visitor"
- D. "We need a firewall"

**3.** A payment company calls your program with "paid". Which question comes first?

- A. How fast is the call?
- B. How do we know that it was really the payment company?
- C. Which language does it use?
- D. Is the call written in JSON?

**4.** What is wrong with "Control: we use encryption. Test: none"?

- A. Nothing
- B. Encryption is not allowed
- C. Nobody can find out whether the control works, or against which threat it helps
- D. The test must be done by a customer

**5.** A design says, "If the check does not answer, the page opens." What is this?

- A. High availability
- B. Failing open: an attacker only has to stop the check
- C. A matter of taste
- D. Good for users, and therefore no finding

## Short answers

**6.** What does STRIDE not ask about? Name two things.

**7.** When should a threat model be looked at again?

## Scenarios

**8.** All 40 threats in a model have the risk "high". The team asks where to begin. What do you do?

**9.** You find a serious fault, and the team says, "There is no time before the start." Who decides, and what do you write down?

## Troubleshooting

**10.** The team says that your diagram is wrong. Is this good or bad, and what do you do?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** It is where an owner, a right, a network or a company changes. Data that crosses it must be checked.
2. **C.** It says who, how and what the harm is. So you can rank it and test a control.
3. **B.** Anybody can send the word "paid". Check a signature, and ask the provider for the state.
4. **C.** Encryption helps against some threats and not against others. A test must be able to fail.
5. **B.** Convenience for users is a real wish. Solve it with another way, for example the telephone.
6. For example privacy, safety of people, and honest mistakes.
7. When data, partners, ways in or rights change, after an incident, and at a planned date.
8. Rank them against each other: which one would you repair if you had only one day? Talk about the different answers, and use small numbers. Then begin with the threats that are likely and harmful, and cheap to repair.
9. The owner of the risk decides, and not the reviewer or the developer. Write down the fault, the harm, the decision, the name, the reason and a date. Offer a smaller start without the dangerous part.
10. Good. Now you learn how the system really works. Correct it together, and look again at the threats of the parts that changed.

</details>
