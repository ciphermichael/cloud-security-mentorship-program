# Teaching guide: week 1, Linux, Git and lab setup

For the mentor. The learner material is in [week 1](../../weeks/week-01-linux-git-and-lab-setup/README.md).

## What learners should leave with

They can answer a question from a log by building a pipeline in steps, and they know that deleting a secret does not undo its exposure. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Run lab parts 1 to 4 yourself.
- Ask learners to finish their computer setup at least two days before. Setup problems are the main reason people give up in this week, so offer a short call to anyone who is stuck.
- Check that Windows users are working in their WSL home folder.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "A server was behaving oddly this morning. What would you look at first?" Collect answers. |
| 10-30 | Build the failed sign-in pipeline together, one command at a time |
| 30-50 | Pairs find the successful sign-in and what followed |
| 50-60 | Each pair gives one thing they know and one thing they do not |
| 60-80 | Demonstration: a secret in Git, described below |
| 80-90 | Return to the opening question. What did the log not show? |

## Demonstration

1. Commit a file with a fake password, delete it and commit again.
2. Ask who thinks it is gone. Show `git log -S` and `git show`.
3. Ask what to do first. Most people say "rewrite the history". Ask what that does for someone who cloned the repository a minute ago.
4. Agree on the order: revoke, check the logs, replace, then clean up.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They type a long pipeline and cannot find the error | Remove commands from the end until the output makes sense |
| They forget `sort` before `uniq` | Give them five lines on paper and have them act as `uniq` |
| They read `-perm -0002` as "mode 0002" | Explain the dash as "at least these bits" |
| They use `sudo` for every error | Ask what the refusal is telling them |
| They fear breaking Git | Have them delete a tracked file on purpose and restore it |
| They think the 140 failures are the incident | Ask what the attacker had at 02:21 that they lacked at 02:20 |

## Discussion questions

- The attacker had root access. How much do you trust the log?
- When is it right to turn off a compromised server at once, and what would you lose?
- Should a team block an address after ten failures? Who could that hurt?

There is no single right answer. Look for reasoning about evidence, impact and recovery.

## Marking

- Run the script with `check_audit.py` first, then with cases of your own. Useful ones are an empty folder, a symbolic link to a file outside the folder, a file name with a line break and a key inside a binary file.
- Agree in advance how you treat a line break in a name. The assignment does not require it, so give credit for handling it but do not deduct marks.
- Search the submitted repository's history for secrets, not only its current files.
- In the incident note, reward clear statements about what is unknown.
- Always hold the short discussion in the [rubric](../../weeks/week-01-linux-git-and-lab-setup/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to make the script report its findings as JSON. This prepares them for week 3.
- Ask them to list the settings in `sshd_config` that would have stopped this attack.

## Support for learners who are behind

Let them do lab parts 1, 2 and 4 this week and submit the script a week later. They need Git from now on, so do not postpone part 4.
