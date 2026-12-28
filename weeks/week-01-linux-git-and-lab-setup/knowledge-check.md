# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** A file has mode `640`. What can a user do who is not the owner and not in the group?

- A. Read it
- B. Read and write it
- C. Nothing with its contents
- D. Run it

**2.** You run `uniq -c` on a list of addresses and see the same address several times. Why?

- A. `uniq` ignores numbers
- B. The list was not sorted first
- C. The addresses have different ports
- D. `-c` prints every line

**3.** A database listens on `0.0.0.0:5432`. What does that mean?

- A. It accepts no connections
- B. It accepts connections from this computer only
- C. It accepts connections on every IPv4 address the server has
- D. It is protected by a firewall

**4.** You committed a mistake and pushed it to a shared branch. Which command undoes it and keeps the history?

- A. `git reset --hard`
- B. `git restore`
- C. `git revert`
- D. `git rm`

**5.** Which finding is most urgent on a server where many staff can log in?

- A. A public web page with mode `644`
- B. A script with mode `777` that root runs every night
- C. A program with mode `755`
- D. A private key with mode `600`

## Short answers

**6.** Why should a script use `"$file"` and not `$file`?

**7.** A colleague adds `2>/dev/null` to a `find` command because the output was messy. What is the risk?

## Scenarios

**8.** You see 5,000 failed sign-ins and no success from one address. A second address has two failures and then a success at 03:00, for a user who works in the daytime. Which do you look at first, and why?

**9.** A developer pushed an access key to a public repository ten minutes ago, then deleted it in a new commit. Give your steps in order.

## Troubleshooting

**10.** `./audit.sh` prints `Permission denied`, although you own the file. What is the likely cause, and what are two ways to run it?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** The last digit is for others, and 0 gives nothing. They may still see the file's name if they can read the folder.
2. **B.** `uniq` only merges equal lines that are next to each other. Sort first.
3. **C.** A firewall may still block the traffic, but the database itself is not limiting it. Nothing in the address tells you that a firewall exists.
4. **C.** `git revert` adds a new commit that reverses the change. `git reset --hard` rewrites the branch and can destroy uncommitted work.
5. **B.** Any user can add a command to the script, and it will run as root. The others are normal for their purpose.
6. Without quotes the shell splits the value at spaces and expands characters such as `*`. A file named `my file` becomes two arguments, and the script may act on the wrong files.
7. The errors may say that folders could not be read. The search was then incomplete, but the output looks complete. If the errors are noise, save them to a file and check it.
8. The second. It is a success, it is unusual for that user, and a couple of guesses may mean that the attacker already had the password. The first address is a failed attack: block it if that helps, and confirm that there was no success from other addresses.
9. Revoke the key now, because deleting the file does not remove it from history and tools find new keys within minutes. Then check the logs for use of the key, and treat any use as an incident. Next, issue a replacement that is stored properly, or remove the need for a key. Finally, clean the repository and add secret scanning.
10. The file does not have the run permission. Run `chmod u+x audit.sh` and try again, or run `bash audit.sh`, which only needs read permission.

</details>
