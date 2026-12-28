# Assessment framework

Assessment here answers one question: could you do this at work, without help, and explain it?

## Weighting

| Component | Weight | How the mark is made |
| --- | --- | --- |
| Weekly assignments | 30% | Average of your rubric scores |
| Practical labs | 25% | Share of labs completed with full evidence |
| Portfolio projects | 20% | Average of your project scores |
| Knowledge checks | 10% | Average of your first attempts |
| Capstone | 15% | Capstone rubric |

To complete the programme you need **70% overall**, at least **50% in each component**, and a passed capstone.

## What we look for

| Quality | Weak | Strong |
| --- | --- | --- |
| Technical accuracy | Works by chance | Correct, and tested where it could fail |
| Security reasoning | Repeats a tool's output | Weighs reach, impact and combination |
| Implementation | One large script | Small, tested and safe by default |
| Troubleshooting | Changes things until it works | Finds the cause and can show it |
| Evidence | "It worked" | Another person can repeat it |
| Communication | Lists facts | Helps the reader to decide |
| Judgement | One option | Compares options and says when the choice is wrong |

## Rules

- **Explaining is part of passing.** If you cannot explain your work, it does not pass.
- **Unknown is an acceptable answer. Hiding it is not.** State what you did not test.
- **You can resubmit.** Correct the work and add a note on what you learned. The new mark counts.
- **AI tools and documentation are allowed.** Say how you used them. Do not paste credentials or private data into them.
- **Knowledge checks count once.** Take them again to learn, but record your first score.

Unsafe work does not pass until it is fixed. This includes real credentials, testing without permission and destructive automation without safeguards.

## Project rubric

| Category | Marks | Pass standard |
| --- | --- | --- |
| Runs from a clean clone | 20 | A reviewer succeeds using only the README |
| Correctness and tests | 25 | Tests cover pass, fail and error, and run in CI |
| Security | 20 | Least privilege, safe defaults and a threat model |
| Design decisions | 15 | Reasons and costs are given |
| Documentation | 10 | Limits, troubleshooting and cleanup are clear |
| Discussion | 10 | You can defend it and suggest improvements |

## Capstone rubric

| Category | Marks | Pass standard |
| --- | --- | --- |
| Architecture and threat model | 20 | Controls trace back to threats |
| Infrastructure and identity | 20 | Deployed from code, with least privilege shown |
| Detection and response | 20 | An attack simulation is detected, and the response is approved and reversible |
| Delivery pipeline | 10 | Gates stop a seeded defect |
| Evidence and testing | 15 | Failures are tested as well as successes |
| Presentation | 15 | Clear to technical and non-technical listeners, with limits and costs |

## Marking your own work

1. Finish the work, then leave it for a day.
2. Mark it with the rubric and write down the evidence for each score.
3. If you cannot point to evidence, choose the lower score.
4. Ask someone to follow your README without your help.

Record results in the [progress tracker](../templates/progress-tracker.md).
