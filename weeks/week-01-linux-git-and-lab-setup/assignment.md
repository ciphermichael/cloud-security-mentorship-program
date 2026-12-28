# Assignment: write a file audit

Allow about three hours. Finish the [lab](lab-guide.md) first.

## Scenario

After the break-in on `web-01`, Harbourline wants to check its other servers for the same mistakes. You will write a script that reports risky files, and a short incident note for the operations manager, who is not a security specialist.

## 1. Write `audit.sh`

The script takes one folder and reports risky files below it:

```bash
bash audit.sh /srv/app
```

### What it reports

| Label | When |
| --- | --- |
| `WORLD-WRITABLE` | Others can write to the file |
| `KEY-EXPOSED` | The name ends in `.pem` or `.key`, or starts with `id_`, and the group or others have any access. Skip names that end in `.pub`. |
| `SECRET` | The file contains `AKIA` followed by 16 capital letters or digits, which is the form of an AWS access key ID |

### How it reports

- One line for each problem: the label, a space, and the path relative to the folder. For example, `WORLD-WRITABLE scripts/backup.sh`.
- Lines are sorted. Use `LC_ALL=C` so that the order is the same on every computer.
- Never print the secret itself.
- If a file cannot be read or a folder cannot be entered, say so on standard error and carry on with the rest.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Everything was checked and nothing was found |
| 1 | Everything was checked and there is a problem |
| 2 | The folder is missing, or the command was used wrongly |
| 3 | At least one file or folder could not be read, so the result is incomplete. Use this even if there is also a problem. |

Code 3 matters most. A script that reports "nothing found" when it could not look is worse than no script.

### Constraints

- Use Bash and standard tools only.
- Handle file names that contain spaces or begin with a dash.
- The script must not change anything in the folder.
- Regular files only. Do not follow symbolic links.

### Check it

From `labs/week-01-linux`, with the path to your script:

```bash
python check_audit.py ../../my-work/audit.sh
```

It runs your script on temporary folders with known contents and names each case that fails. Do not edit the checker. A reviewer will also try cases you have not seen.

## 2. Write an incident note

Write one page about the `web-01` attack for the operations manager:

1. **What happened**, in three sentences without technical terms.
2. **What we know**, with times and the evidence for each point.
3. **What we do not know**, and how to find out.
4. **What to do today**, in order, with the reason for the order.
5. **What would have prevented it.** Give two controls, and one thing each would not stop.

## Submission

Create your own portfolio repository on GitHub and add a folder named `week-01`:

```text
week-01/
├── audit.sh
├── check-output.txt
├── incident-note.md
└── README.md
```

The `README.md` says what the script does, how to run it and what it cannot find.

Work on a branch, make at least three commits with clear messages, and open a pull request. If you work with a mentor, ask them to review it. If you work alone, review it yourself a day later, then mark it with the [rubric](assessment-rubric.md).

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `check_audit.py` reports 13 of 13 with the original file
- The script never prints a secret and never changes a file
- The note separates what is known from what is assumed
- The history has clear commits and contains no secret
- The README states at least two limits of the script
