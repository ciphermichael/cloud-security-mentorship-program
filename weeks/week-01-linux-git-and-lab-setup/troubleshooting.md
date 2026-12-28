# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Setup

| Symptom | Cause | Fix |
| --- | --- | --- |
| `python: command not found` | The virtual environment is not active | Run `source .venv/bin/activate` from the repository root |
| `cannot import name 'UTC'` | An older Python is running | Activate the virtual environment, then check that `python --version` shows 3.12 |
| `error: ./practice exists` | You already created the files | Run `python make_lab.py --force` to start again. It only replaces a folder it created. |
| Every file has mode `777` in WSL | You are working under `/mnt/c` | Clone the repository into your WSL home folder |

## Command line

| Symptom | Cause | Fix |
| --- | --- | --- |
| The prompt changes to `>` or `quote>` | A quote or bracket was not closed | Press Ctrl+C and type the command again |
| The terminal seems frozen | The command is waiting for input or still running | Press Ctrl+C. If you are in `less`, press `q`. |
| `No such file or directory` | You are in a different folder | Run `pwd` and `ls`, then use the right path |
| `Permission denied` on a script | It has no run permission | Use `bash script.sh`, or `chmod u+x script.sh` |
| `find: illegal option` or odd `sed` results | macOS and Linux versions differ | Use the options shown in the lab, which work on both |

Do not add `sudo` to make an error go away. First find out why access was refused.

## Processes and ports

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Address already in use` | Another program uses port 8765 | Find it with `ss` or `lsof`, or use another port number |
| `kill: no such process` | The server already stopped, or `$server` is empty | Check that you use the same terminal window in which you started it |

## Git

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Author identity unknown` | No name is set | Run the two `git config` commands from lab part 4 |
| Git opens an editor you do not know | You left out `-m` or `--no-edit` | In Vim, type `:q!` and press Enter |
| `nothing to commit` | You did not save or stage the file | Save it, then run `git add` |
| `detached HEAD` | You checked out a commit, not a branch | Run `git switch main` |
| `Authentication failed` when pushing | GitHub does not accept account passwords | Set up an SSH key, or sign in with the GitHub CLI |

## The assignment checker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `expected [...], got []` | Your script found nothing | Run it by hand on `practice` and compare |
| Only "spaces and dashes in names" fails | Names are split or read as options | Quote every variable, and use `find . -print0` with `read -d ''` |
| "file it cannot read" fails and you are root | Root can read everything | Run the checker as a normal user |
| `the output shows the secret` | You print the matching line | Use `grep -q`, which prints nothing |
| `mapfile: command not found` on macOS | macOS has an old version of Bash | Use a `while read` loop |

If you are still stuck, open an issue with the command, the full error and what you have tried.
