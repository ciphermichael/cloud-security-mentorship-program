# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A customer can open another customer's booking by changing a number in the address. Which scanner will most likely tell you?

- A. SAST
- B. SCA
- C. Secret scanning
- D. Probably none of them

**2.** What does an EPSS value of 0.02 say?

- A. The damage is small
- B. The estimated probability of exploitation in the next 30 days is about 2%
- C. 2% of systems are affected
- D. You are not affected

**3.** What does a sanitizer do in a taint rule?

- A. It deletes the data
- B. It marks a step after which the value is no longer dangerous
- C. It repairs the code
- D. It hides the finding

**4.** You find a cloud key in an old commit. What comes first?

- A. Rewrite the history
- B. Revoke the key
- C. Delete the line
- D. Make the repository private

**5.** An SBOM made from `requirements.txt` with three packages lists three parts. What is most likely missing?

- A. Nothing
- B. The packages that those packages need, and C libraries inside them
- C. The names of the developers
- D. The licence of Python

## Short answers

**6.** What is the difference between "not affected" and "accepted"?

**7.** Why must an exception have an end date, even if the reason is good?

## Scenarios

**8.** Your scanner reports 400 findings on its first day. The manager wants the gate to block everything from tomorrow. What do you propose?

**9.** A vulnerability has CVSS 9.8, is not in the KEV catalog, and concerns a function that you do not call. Another has CVSS 6.5, is in the KEV catalog, and strangers can reach it. Which comes first, and why?

## Troubleshooting

**10.** The scan is green, and yesterday it had twelve findings. Nobody has repaired anything. Name three things to check.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **D.** The code looks normal. Whether this customer may see this booking is a rule of your business. Test it yourself.
2. **B.** It is an estimate for the whole internet, and not for your program.
3. **B.** For example `int(...)`. A wrong sanitizer hides real faults, so test it.
4. **B.** Copies may exist anywhere. A revoked key is worthless.
5. **B.** Use a lock file or the finished image for a fuller list.
6. "Not affected" means that the fault cannot do harm here, and you can show it. "Accepted" means that it can, and somebody with the authority has decided to wait.
7. The code, the attackers and the available repairs change. The date makes somebody look again.
8. Block only new findings and those that are used by attackers. Put the old ones on a list with owners, and reduce it step by step. A gate that stops everybody is switched off quickly.
9. The second. Attackers use it, and they can reach it. For the first, write down the evidence that the function is not called, and upgrade at the next normal chance.
10. Whether the scanner ran at all, and on which files. Whether its rules or its database loaded. Whether somebody changed the configuration, ignored a folder or added an exception. Also check that the step can fail.

</details>
