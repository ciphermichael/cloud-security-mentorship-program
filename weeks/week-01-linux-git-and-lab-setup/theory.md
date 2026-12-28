# Theory: Linux, Git and lab setup

Read sections 1 and 2 before lab part 1, sections 3 and 4 before parts 2 and 3, and section 5 before part 4.

## 1. The command line

A **shell** is a program that reads commands and runs them. Bash is the usual shell on Linux servers. macOS uses zsh, which behaves the same for everything in this week.

A command has a name, options and arguments:

```text
grep   -i -n     'failed password'   logs/auth.log
name   options   argument            argument
```

You will use these most often:

| Task | Command |
| --- | --- |
| Where am I? | `pwd` |
| What is here? | `ls -la` |
| Go somewhere | `cd logs`, `cd ..` |
| Read a file | `less auth.log` (press `q` to leave) |
| See the start or end | `head auth.log`, `tail auth.log` |
| Search in files | `grep 'text' file` |
| Search for files | `find . -name '*.log'` |
| Get help | `man grep` |

### Paths

An **absolute path** starts at the root of the system, such as `/etc/ssh/sshd_config`. A **relative path** starts where you are, such as `logs/auth.log`. A single dot means the current folder, and two dots mean the folder above.

Some folders matter in every investigation:

| Folder | Holds |
| --- | --- |
| `/etc` | Configuration |
| `/var/log` | Logs |
| `/home`, `/root` | Users' files, including SSH keys |
| `/tmp` | Temporary files that anyone can create |

### Quote your arguments

The shell acts on spaces and characters such as `*` and `$` before the command sees them. `rm old files.txt` tries to delete two files, `old` and `files.txt`. Put names and patterns in single quotes unless you want the shell to act on them. In a script, write `"$file"`, not `$file`.

This is a security matter too. A script that handles names without quotes can be made to act on files its author never intended.

## 2. Pipelines

Every command can read from standard input and write to standard output. A pipe, `|`, connects one command's output to the next one's input. This lets you build an answer in steps:

```mermaid
flowchart LR
    L[(auth.log<br>162 lines)] --> G["grep<br>keep failed logins"]
    G --> O["grep -o<br>keep the address"]
    O --> S["sort<br>group equal lines"]
    S --> U["uniq -c<br>count each group"]
    U --> R["sort -rn<br>largest first"]
    R --> A[Who failed most?]
```

`uniq` only merges lines that are next to each other. That is why `sort` comes first, and forgetting it is a common cause of wrong counts.

Build a pipeline one command at a time and look at the output after each step. A pipeline that is wrong still prints something.

Three more things to know:

- `>` writes output to a file and **replaces** what was there. `>>` adds to the end.
- Errors go to a separate stream, standard error. `2>/dev/null` hides it, so it can also hide the reason your answer is incomplete.
- Every command returns an **exit code**. Zero means success. `echo $?` shows the last one. Scripts and pipelines depend on it.

## 3. Users and permissions

Linux decides access from a file's owner, group and mode:

```text
-rwxr-x---  1 deploy  web  512 Nov 30 02:00 backup.sh
 │  │  │      owner   group
 │  │  └ others: nothing
 │  └ group: read and run
 └ owner: read, write and run
```

Each set is often written as a number, where read is 4, write is 2 and run is 1. The mode above is `750`.

| Mode | Meaning | Typical use |
| --- | --- | --- |
| `600` | Owner reads and writes | Private keys |
| `640` | Group can also read | Configuration with secrets |
| `644` | Everyone can read | Public web pages |
| `755` | Everyone can read and run | Programs |
| `777` | Everyone can change it | Almost never correct |

For a folder, "run" means permission to enter it, and "write" means permission to add and delete files in it. Someone who can write to a folder can usually replace a file in it, even if they cannot change the file itself.

**Why a world-writable script is serious.** If `backup.sh` has mode `777` and the system runs it as root each night, any user who can log in can add a line to it. That line runs as root. This is **privilege escalation**, and it needed no software flaw.

### Root and sudo

The **root** user can do anything. `sudo` lets a named user run commands as root and records each use. Prefer it to signing in as root, because the log then shows who acted. Review `sudo` rules as you would administrator roles in the cloud.

## 4. Processes and ports

A **process** is a running program. It runs as a user and has that user's access. A process that accepts network connections listens on a **port**.

The address it listens on decides who can reach it:

| Listening on | Reachable from |
| --- | --- |
| `127.0.0.1:8080` | This computer only |
| `0.0.0.0:8080` | Every IPv4 network the computer is connected to, unless a firewall blocks it |
| `[::]:8080` | Every IPv6 network, and often IPv4 too |

Databases and admin pages are often exposed by a single setting that listens on `0.0.0.0`. When you investigate a server, ask of every listening port: which program is it, which user runs it, and who needs to reach it?

## 5. Git

Git records a project as a series of **commits**. A commit is a snapshot of all tracked files, with an author, a date, a message and a link to the commit before it.

```mermaid
flowchart LR
    W[Working folder] -->|git add| I[Staging area]
    I -->|git commit| L[(Local history)]
    L -->|git push| R[(GitHub)]
    R -->|git pull| W
    L -->|git restore| W
```

Reading the diagram:

- **Components:** your files, a staging area that holds what the next commit will contain, your full local history, and a remote copy.
- **Trust boundary:** the push. Before it, a mistake is yours alone. After it, assume that others have a copy.
- **Controls:** read `git diff --staged` before each commit. Scan for secrets before each push. Protect the main branch so that changes need a review.
- **Failure:** if GitHub is unavailable, you still have the full history and can keep working.

A **branch** is a movable name for a line of commits. Work on a branch, then open a pull request so that someone can review the change before it reaches `main`.

### Undoing things

| Situation | Command | Effect |
| --- | --- | --- |
| Discard edits to a file you have not committed | `git restore file` | Your edits are lost |
| Remove a file from the next commit | `git restore --staged file` | Your edits are kept |
| Undo a commit you have shared | `git revert <commit>` | Adds a new commit, so history is kept |
| Move a branch back to an older commit | `git reset --hard <commit>` | Destroys uncommitted work. Avoid it until you know Git well. |

### Secrets in history

If you commit a password and delete it in the next commit, it is still in the first one. Anyone with a copy of the repository can read it. Rewriting history does not recall copies that others already have, and automated tools watch public repositories for new keys.

So the order is always:

1. **Revoke or change the secret.** This is the only step that makes it harmless.
2. Check the logs for use of it while it was exposed.
3. Remove it from the code, and load it from a secret store or the environment.
4. Consider cleaning the history.

### What a commit proves

The author name on a commit is only text that the author typed. Anyone can commit under any name. If you need proof, use signed commits and protected branches.

## 6. How this appears in cloud work

| This week | Later |
| --- | --- |
| Reading `auth.log` | CloudTrail and SIEM queries, weeks 9 to 11 |
| File permissions | IAM policies, week 5 |
| Listening addresses | Security groups and private endpoints, week 6 |
| Secrets in Git | Secret managers, week 7, and scanning, week 14 |
| Reviewing a change in Git | Pipelines, week 13 |

## Key points

- Build pipelines one step at a time, and check each step.
- Hidden errors make incomplete answers look complete.
- Look for keys that others can read and scripts that others can change.
- A service on `0.0.0.0` is open to every network the machine is on.
- Revoke an exposed secret first. Deleting it is not enough.
