# Week 1: Linux, Git and lab setup

**Phase 1: Technical and cloud foundations** · [Phase index](../../curriculum/phase-01-foundations/README.md)

Most cloud servers run Linux, most security evidence is text, and most security work is reviewed in Git. This week you learn to find an attack in a log, spot a file that the wrong people can read, and record your work so that others can check it.

## Learning objectives

By the end of the week you can:

1. Move around a Linux system and read, search and summarise files.
2. Combine small commands to answer a security question from a log.
3. Read file permissions and find the ones that are dangerous.
4. Find which program is listening on a port, and who can reach it.
5. Record work in Git, and undo a mistake without losing work.
6. Explain why deleting a secret from a repository does not make it safe.

## Before you start

- **Knowledge:** none beyond the [prerequisites](../../docs/prerequisites.md)
- **Tools:** Git and Python 3.12, from the [lab environment guide](../../docs/lab-environment-setup.md). On Windows, use WSL.
- **Accounts:** none for the required work
- **Cost:** nothing for the required work

## Schedule

Plan for 10 to 12 hours. If you have never used a command line, allow a few more.

| Session | Work | Time |
| --- | --- | --- |
| 1 | Set up your computer. Read [theory](theory.md) sections 1 and 2. | 2 h |
| 2 | [Lab](lab-guide.md) part 1: find the attack in a log | 1.5 h |
| 3 | Theory sections 3 and 4, then lab parts 2 and 3 | 2 h |
| 4 | Theory section 5, then lab part 4: Git | 1.5 h |
| 5 | [Assignment](assignment.md) | 3 h |
| 6 | [Knowledge check](knowledge-check.md) and corrections | 1 h |
| Optional | Lab part 5: secure a cloud account | 1 h |

## You are finished when

- [ ] You can say who attacked `web-01`, how they got in and what they did next
- [ ] You can explain each risky permission in the practice folder
- [ ] You have recovered a deleted file and a removed secret from Git
- [ ] Your assignment meets the pass standard in the [rubric](assessment-rubric.md)
- [ ] You scored at least 70% on the knowledge check

If something fails, see [troubleshooting](troubleshooting.md). For further reading, see [resources](resources.md).
