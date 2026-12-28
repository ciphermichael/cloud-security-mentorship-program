# Week 3: Python for security automation

**Phase 1: Technical and cloud foundations** · [Phase index](../../curriculum/phase-01-foundations/README.md)

Security teams handle more logs, accounts and settings than anyone can read. Small tools do the reading. But a tool that fails quietly is dangerous, because people believe its clean report. This week you learn to write tools that are tested, handle bad data and say what they could not check.

## Learning objectives

By the end of the week you can:

1. Write a command-line tool with clear errors and useful exit codes.
2. Read JSON, CSV and log data that may be damaged or hostile.
3. Find an attack pattern in events with a moving time window.
4. Read every page of an API, retry when it helps, and stop when it does not.
5. Test your code without a network or a cloud account.
6. Separate "nothing is wrong" from "I could not check".

## Before you start

- **Knowledge:** the command line and Git from [week 1](../week-01-linux-git-and-lab-setup/README.md). You should be able to read a Python function, a loop and a dictionary. If not, do chapters 3 to 5 of the [Python tutorial](https://docs.python.org/3.12/tutorial/) first and allow another week.
- **Tools:** Git and Python 3.12, set up as in [getting started](../../docs/getting-started.md)
- **Accounts:** none
- **Cost:** nothing

## Schedule

Plan for 12 to 14 hours.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Read [theory](theory.md) sections 1 to 3 | 1.5 h |
| 2 | [Lab](lab-guide.md) part 1: data that you cannot trust | 2 h |
| 3 | Lab parts 2 and 3: detection and command line | 2.5 h |
| 4 | Theory sections 4 and 5, then lab part 4: an API with pages | 2 h |
| 5 | [Assignment](assignment.md) | 4 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |

## You are finished when

- [ ] Your analyser finds the spray, and the account it got into, in the sample
- [ ] You can explain why the shared office address is not reported
- [ ] Your tests pass, and you have seen each important one fail
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
