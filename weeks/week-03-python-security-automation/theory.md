# Theory: Python for security automation

Read sections 1 to 3 before lab part 1, and sections 4 and 5 before lab part 4.

## 1. What makes a security tool trustworthy

Anyone can write a script that works on good data. A security tool must also be right about what it does **not** know.

```mermaid
flowchart LR
    I[Input] --> V{Valid?}
    V -->|yes| C{Can it be checked?}
    V -->|no| E[ERROR]
    C -->|yes, and it is fine| P[PASS]
    C -->|yes, and it is not| F[FAIL]
    C -->|no| N[NOT_ASSESSED]
```

The academy uses these four results everywhere:

| Result | Meaning | Example |
| --- | --- | --- |
| `PASS` | Checked and fine | The key is 20 days old |
| `FAIL` | Checked and not fine | The key is 700 days old |
| `ERROR` | The check broke | The date cannot be read |
| `NOT_ASSESSED` | The check could not run | No permission to list keys |

If the last two are reported as `PASS`, a missing permission makes an account look secure. The shared package has a `Finding` class with these states, and you will use it in the assignment.

## 2. Input is untrusted

Data is untrusted when someone outside your control can influence it. That includes log lines, file names, tags on cloud resources and most API responses.

| Risk | Example | Defence |
| --- | --- | --- |
| Damaged data stops the tool | One bad line in a log | Handle errors for each record, then count and report them |
| Wrong type changes the meaning | `"false"` counts as true | Check types, not only presence |
| Data is run as code | `eval`, `pickle.load`, `yaml.load` | Use `json`, and `yaml.safe_load` |
| Data becomes part of a command | `os.system("ping " + host)` | `subprocess.run(["ping", "-c", "1", host])`, after checking that `host` is a valid name or address |
| Data controls the terminal or a web page | A user name with control characters | Escape it on output |
| Data is too large | A huge file | Read line by line, and set limits |

A list of arguments stops the shell from interpreting the text, but the program still receives it. A host that begins with `-` could be read as an option, so you need to validate it as well.

### Secrets

- Never write a secret in code, in a test or in an error message.
- Read it from the environment or a secret store.
- Do not print whole records while you debug. Print the fields that you need.

For AWS, let the SDK find credentials for you. Never accept an access key as a command-line option, because other users of the computer may see it in the process list, and it stays in the shell history.

## 3. Errors and exit codes

People read messages. Programs read exit codes. A pipeline that runs your tool will continue if the code is 0, whatever your message says.

Catch only the errors that you expect, and only where you can do something useful:

```python
# Hides every problem, including your own mistakes
try:
    check(record)
except Exception:
    pass

# Names the problem and keeps going
try:
    created = date.fromisoformat(record["created"])
except (KeyError, ValueError):
    return error_finding(record, "the creation date is missing or not valid")
```

Send results to standard output and messages to standard error. Then `tool > result.json` gives a clean file, and the user still sees the errors.

### Time

- Store and compare times in UTC, with a time zone.
- Pass "now" into a function as an argument. A test can then use a fixed date, and it will still pass next year.
- Decide what happens exactly at a limit, write it down and test it. Is a key that is 90 days old too old, or still fine?

## 4. Tests

A test calls your code with a known input and checks the result. For security tools, the most valuable tests are often the ones about bad input.

| Test | Question it answers |
| --- | --- |
| Normal case | Does it find the problem? |
| Harmless case that looks similar | Does it stay quiet when it should? |
| Exactly at the limit | Is the comparison right? |
| Damaged input | Does it report an error, not a pass? |
| Refused or failing service | Does it say that the result is incomplete? |

**See each test fail once.** Break the code on purpose, watch the test fail and then repair it. A test that cannot fail gives false confidence.

### Test without the network

Tests that call real services are slow, cost money and fail for reasons unrelated to your code. Keep the network call in one small function and pass that function in. A test then passes a false one, as in lab part 4.

This has a limit. A false API behaves as *you* believe the real one behaves. If you are wrong, the test passes and the tool fails. Check your belief against the documentation, and try the tool once against a real test account when you can.

## 5. Working with APIs

- **Pages.** Most list operations return part of the result. In `boto3`, use a paginator, as in `client.get_paginator("list_users")`. Forgetting this is a frequent cause of incomplete security reports.
- **Limits.** Services answer `429` or a similar error when you ask too often. Wait longer after each attempt. When many clients run at once, add a random extra delay so that they do not all return together.
- **Timeouts.** Always set one. Without it, a tool can wait for ever.
- **Retries.** Repeat only what is safe to repeat. Reading twice is harmless. Creating a user twice may not be.
- **Least privilege.** A tool that reports should have read-only access. Then a mistake in it cannot change anything.

## 6. Dependencies

Each package you install runs with your access. Before you add one, ask whether the standard library is enough, who maintains the package and whether the name is spelt correctly. Attackers publish packages with names that are one letter different from popular ones.

Lock versions and hashes, as the academy does in `requirements-dev.lock`. Week 14 covers this in depth.

## Key points

- "Could not check" is never a pass.
- Validate types and formats at the edge, and escape on output.
- Exit codes are part of the design.
- Test the harmless case, the limit and the damaged input.
- Read every page, set timeouts and limit retries.
