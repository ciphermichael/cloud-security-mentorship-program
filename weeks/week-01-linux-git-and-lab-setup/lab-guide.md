# Lab guide: investigate a server

<!-- lab: labs/week-01-linux -->

**Harbourline** is a fictional ferry company that sells tickets online. Its web server, `web-01`, was behaving oddly this morning. A colleague has copied some files from it for you. All the files are synthetic, and the addresses come from ranges reserved for documentation.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Find the attack in a log | None | Free |
| 2 | Find dangerous permissions | None | Free |
| 3 | See what is listening | None | Free |
| 4 | Use Git, and recover from mistakes | None | Free |
| 5 | Optional: secure a cloud account | AWS, Azure or Google Cloud | No charge expected |

Parts 1 to 4 run on your computer and contact no other system. The commands and outputs in them are tested automatically on Ubuntu. Column spacing may differ on your computer.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then, from the repository root:

```bash
cd labs/week-01-linux
```

<!-- run -->

```bash
python make_lab.py
cd practice
ls
```

<!-- output -->

```text
Created ./practice
etc
keys
logs
notes
scripts
```

On Windows, work inside your WSL home folder, not under `/mnt/c`. Linux permissions do not work normally there.

## Part 1: find the attack in a log

`logs/auth.log` records sign-ins to `web-01`. Read it with `less logs/auth.log` for a minute before you search it. Notice what a normal line looks like.

**1. How big is it, and what does it cover?**

<!-- run -->

```bash
wc -l logs/auth.log
head -n 1 logs/auth.log
tail -n 1 logs/auth.log
```

<!-- output -->

```text
162 logs/auth.log
2026-11-30T01:00:00Z web-01 sshd[800]: Accepted publickey for maya from 198.51.100.7 port 50111 ssh2
2026-11-30T03:48:00Z web-01 sshd[814]: Accepted publickey for maya from 198.51.100.7 port 50111 ssh2
```

**2. Which addresses failed to sign in, and how often?** Run this one command at a time, adding the next after each `|`. Watch how the output changes.

<!-- run -->

```bash
grep 'Failed password' logs/auth.log | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn
```

<!-- output -->

```text
140 from 203.0.113.50
3 from 198.51.100.7
```

Both addresses have failures. Why is only one of them suspicious? Write down your reason before you go on.

**3. Which accounts did the first address try?** Write this yourself, then compare.

<details>
<summary>One way to do it</summary>

<!-- run -->

```bash
grep 'Failed password' logs/auth.log | grep 'from 203.0.113.50' |
  sed -E 's/.* for (invalid user )?([a-z]+) from .*/\2/' | sort | uniq -c | sort -rn
```

<!-- output -->

```text
28 test
28 root
28 deploy
28 backup
28 admin
```

`sed` replaces each line with the part you captured in brackets. The words "invalid user" show which names do not exist on the server. `root` and `deploy` do not have them, so those two are real accounts.

</details>

**4. Did they get in?** Failed attempts are normal on any server that faces the internet. A success after them is not.

<!-- run -->

```bash
grep 'Accepted' logs/auth.log | grep '203.0.113.50'
```

<!-- output -->

```text
2026-11-30T02:21:11Z web-01 sshd[958]: Accepted password for deploy from 203.0.113.50 port 40999 ssh2
```

**5. What did they do next?**

<!-- run -->

```bash
grep 'sudo' logs/auth.log | cut -d ' ' -f 1,4-
```

<!-- output -->

```text
2026-11-30T02:21:42Z deploy : USER=root ; COMMAND=/usr/bin/id
2026-11-30T02:22:15Z deploy : USER=root ; COMMAND=/usr/bin/cat /srv/app/etc/app.conf
2026-11-30T02:23:30Z deploy : USER=root ; COMMAND=/usr/bin/tee -a /home/deploy/.ssh/authorized_keys
```

**6. Write a timeline.** In your notes, record when the attack began, when it succeeded, what was done and what you do not know. Say why changing the `deploy` password would not be enough to remove this attacker.

<details>
<summary>What a good answer includes</summary>

- Guessing began at 02:00:00 and succeeded at 02:21:11, as `deploy`.
- The attacker could use `sudo`, so treat the whole server as compromised.
- They read the configuration file, so the database password in it is exposed.
- They appended to `authorized_keys`, which probably added their own SSH key. That key still works after a password change.
- **Unknown:** what was written to that file, whether the database was used, and what else was done after root access. An attacker with root can also edit logs, so a quiet log proves little.

</details>

## Part 2: find dangerous permissions

**1. Look at the files.** Run `ls -lR` and read each mode. Predict which files are a problem.

**2. Find files that anyone can change.** The mode `-0002` matches when the write bit for others is set, whatever the other bits are.

<!-- run -->

```bash
find . -type f -perm -0002
```

<!-- output -->

```text
./scripts/backup.sh
```

**3. Find keys that others can read.**

<!-- run -->

```bash
find . -type f -name '*.key' -perm -0004
```

<!-- output -->

```text
./keys/deploy.key
```

**4. Find passwords.** `-r` searches all files, `-l` prints only the file names, and `-i` ignores case.

<!-- run -->

```bash
grep -rli 'password =' .
```

<!-- output -->

```text
./etc/app.conf
```

Printing only the name is deliberate. If you print the matching line, the password goes into your terminal history, your notes and perhaps your report.

**5. Fix the permissions.**

<!-- run -->

```bash
chmod 755 scripts/backup.sh
chmod 600 keys/deploy.key
chmod 640 etc/app.conf
find . -type f \( -perm -0002 -o -name '*.key' -perm -0004 \)
echo "nothing left to report"
```

<!-- output -->

```text
nothing left to report
```

**6. Think it through.** The key was readable by everyone on the server for an unknown time. Is `chmod 600` enough? What else would you do?

<details>
<summary>Answer</summary>

No. You cannot tell who copied it, so replace the key pair and remove the old public key wherever it is trusted. Changing the mode only protects the new key. The same reasoning applies to the password in `app.conf`.

</details>

## Part 3: see what is listening

**1. Start a small web server** that only your computer can reach. The `&` runs it in the background, and `$!` is its process ID.

<!-- run -->

```bash
python -m http.server 8765 --bind 127.0.0.1 --directory notes >/dev/null 2>&1 &
server=$!
curl --silent --retry 10 --retry-delay 1 --retry-connrefused --output /dev/null \
  --write-out '%{http_code}\n' http://127.0.0.1:8765/
```

<!-- output -->

```text
200
```

**2. Find it as an investigator would.** Use the command for your system:

```bash
ss -ltnp                          # Linux
lsof -nP -iTCP -sTCP:LISTEN       # macOS
```

Find port 8765. Note the program, its process ID and the address it listens on. Run `ps -p "$server" -o user,command` to see which user runs it.

**3. Stop it, and prove that it stopped.**

<!-- run -->

```bash
kill "$server"
wait "$server" 2>/dev/null
curl --silent http://127.0.0.1:8765/ || echo "curl exit code $?"
```

<!-- output -->

```text
curl exit code 7
```

Exit code 7 means that curl could not connect. Your shell may also print a line that says the server was terminated.

**4. Answer in your notes.** Python's web server listens on every address if you leave out `--bind`. Who on a café network could have read the `notes` folder?

## Part 4: use Git, and recover from mistakes

**1. Create a repository.** The two `config` lines set a name for this repository only.

<!-- run -->

```bash
cd ..
mkdir ferry-notes
cd ferry-notes
git init --quiet --initial-branch=main
git config user.name 'Lab Learner'
git config user.email 'learner@example.com'
echo '# Investigation of web-01' > report.md
git add report.md
git commit --quiet -m 'Start the investigation report'
git log --format=%s
```

<!-- output -->

```text
Start the investigation report
```

**2. Work on a branch, and read your change before you commit it.**

<!-- run -->

```bash
git switch --quiet -c add-timeline
echo '- 02:21:11 deploy signed in from 203.0.113.50' >> report.md
git diff | grep '^[+-]'
git add report.md
git commit --quiet -m 'Add the sign-in to the timeline'
```

<!-- output -->

```text
--- a/report.md
+++ b/report.md
+- 02:21:11 deploy signed in from 203.0.113.50
```

**3. Recover a deleted file.**

<!-- run -->

```bash
rm report.md
git status --short
git restore report.md
wc -l report.md
```

<!-- output -->

```text
 D report.md
2 report.md
```

**4. Make a common mistake.** Commit a configuration file with a password, then "remove" it.

<!-- run -->

```bash
cp ../practice/etc/app.conf .
git add app.conf
git commit --quiet -m 'Add configuration for reference'
git rm --quiet app.conf
git commit --quiet -m 'Remove configuration'
ls
```

<!-- output -->

```text
report.md
```

The file is gone. Now search the history:

<!-- run -->

```bash
git log -S 'Not-A-Real-Password' --format=%s
git show 'HEAD~1:app.conf' | grep password
```

<!-- output -->

```text
Remove configuration
Add configuration for reference
password = Not-A-Real-Password
```

The second command prints the password from the earlier commit. Anyone who cloned this repository could do the same.

**5. Undo a commit safely.** Here you revert the last commit, which brings the file back. In real work you would revert a change that broke something.

<!-- run -->

```bash
git revert --no-edit HEAD >/dev/null
git log --format=%s -n 2
```

<!-- output -->

```text
Revert "Remove configuration"
Remove configuration
```

Nothing was erased. Both the removal and its reversal are recorded.

**6. Write the response.** In your notes, list what Harbourline must do if this repository was already on GitHub, in order.

## Part 5, optional: secure a cloud account

This part has not been tested against a live account. Follow the provider's current instructions where they differ.

You do not need a cloud account until a later lab asks for one. If you want to prepare, complete the checklist in the [lab environment guide](../../docs/lab-environment-setup.md#a-safe-cloud-account) with a new account that holds nothing you care about. Providers may ask for a payment card.

Then record for each item what you did and **how you checked it**. For example, "MFA is on" is a claim. "I signed out, signed in again and was asked for a code" is evidence.

## Clean up

<!-- run -->

```bash
cd ..
rm -rf ferry-notes practice
ls
```

<!-- output -->

```text
check_audit.py
make_lab.py
```

Read an `rm -rf` command twice before you run it, and check where you are with `pwd`. There is no undo.

If you want to keep the Git repository, copy it somewhere else first.

## Evidence to keep

- Your timeline of the attack, with the commands that support it
- Your list of risky files, with the reason for each and the fix
- Your answers to the questions in parts 2, 3 and 4
- If you did part 5, your checks, without account IDs or email addresses

## Further challenges

- Count the attacker's attempts for each minute. Was it a person or a program?
- Write one pipeline that lists only addresses with more than ten failures.
- Set up a signed commit and find out what GitHub shows for it.
