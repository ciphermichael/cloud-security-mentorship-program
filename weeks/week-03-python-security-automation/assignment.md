# Assignment: write `keycheck`

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

Harbourline keeps an inventory of AWS access keys in a CSV file. The security team wants a tool that checks it every night in a pipeline and stops the pipeline when a key is too old or no longer used.

A sample is in `labs/week-03-python/assignment/keys.csv`. All of its content is fictional.

## 1. Write the tool

```bash
python keycheck.py keys.csv --as-of 2026-12-01
```

`--as-of` sets the date to compare with. Without it, use today.

### Checks

| Check | Fails when | Severity |
| --- | --- | --- |
| `KEY-01` | The key is active and was created more than 90 days ago | High |
| `KEY-02` | The key is active and has not been used for more than 45 days. If it was never used, count from its creation. | Medium |

- Give one result for each check and key. An inactive key passes both.
- If a check needs a value that is missing or not valid, its result is `ERROR`. A date in the future is not valid. An unknown status is also an error.

### Output

- Print a JSON list to standard output, and nothing else.
- Build each item with `Finding` from `academy_common.findings`, and write it with `to_dict()`.
- `resource` is the user and key ID, joined by a slash: `amir/AKIAEXAMPLEAMIR00001`.
- Never print the `note` column. People put passwords in notes.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every check passed |
| 1 | At least one check failed |
| 2 | The file could not be read, a column is missing or the command was wrong |
| 3 | Nothing failed, but at least one check gave an error |

For code 2, print a short message to standard error, without a traceback. The columns `user`, `key_id`, `status`, `created` and `last_used` are required.

### Check it

From `labs/week-03-python`:

```bash
python assignment/acceptance.py ../../my-work/keycheck.py
```

Do not edit the checker. Reviewers will also run cases you have not seen.

## 2. Write your own tests

Write at least six tests with pytest. Include:

- both sides of each limit
- a harmless key that looks suspicious
- damaged input
- proof that the note is not printed

For two of the tests, record how you broke the code to see them fail.

## 3. Write a README

In one page, explain:

1. What the tool checks and how to run it.
2. What each exit code means, and what a pipeline should do with code 3.
3. Three things it cannot tell you. For example, does a recent `last_used` date prove that the right person used the key?
4. What should replace long-lived keys, in two sentences.

## Submission

Add a folder named `week-03` to your portfolio repository, on a branch with a pull request:

```text
week-03/
├── keycheck.py
├── test_keycheck.py
├── acceptance-output.txt
├── signins.py and its tests, from the lab
└── README.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `acceptance.py` reports 10 of 10 with the original file
- Your own tests pass and cover the cases above
- No key inventory or secret from a real account appears
- The README states what the tool cannot tell you
