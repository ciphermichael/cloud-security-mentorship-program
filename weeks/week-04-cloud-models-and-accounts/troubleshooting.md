# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The matrix checker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `cannot read the matrix: KeyError(...)` | A row or a heading was renamed or removed | Run `git restore matrix.csv` and fill it in again |
| Every cell is wrong after using a spreadsheet | The program saved it with semicolons | Save it as CSV with commas, or edit it in a text editor |
| `'' is not right` | The cell is empty | Write `customer`, `provider` or `shared` |

## The organisation checker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Expecting ',' delimiter` | A comma is missing between entries | Run `python -m json.tool harbourline/design.json` to find the line |
| `Expecting value` near the end | There is a comma after the last entry | Remove it |
| `is named as a parent but does not exist` | A name is spelt in two ways | Names must match exactly |
| `its parents form a loop` | Two groups are each other's parent | Draw it and correct one of them |
| `a field is missing: 'purpose'` | An account has no `purpose` | Use `management`, `logs`, `security`, `workload` or `sandbox` |
| `is not limited by '...'`, although the guardrail exists | It is attached to a different branch | Run `--show` for that account and look at its path |
| `is not in the requirements` | A workload's name or environment is spelt differently | Copy it from `requirements.json` |
| The management account has no guardrails | This is correct | See section 4 of the [theory](theory.md) |

## Design questions

| Question | Where to look |
| --- | --- |
| "Should this be an account or a group?" | A group holds rules. An account holds resources. |
| "Where do I put a guardrail that everyone needs?" | At the root |
| "Do I need an account for every person?" | No. People sign in to accounts through roles or single sign-on. Sandboxes are the usual exception. |

## Live account, optional part

| Symptom | Cause | Fix |
| --- | --- | --- |
| You cannot find a budget page | Your identity may lack access to billing | Sign in as the administrator, and see the provider's budget guide in the [lab environment guide](../../docs/lab-environment-setup.md) |
| The Azure root management group is empty or refused | Nobody has access to it by default | You do not need it for this course |
| Google Cloud shows no organisation | A personal account has projects but no organisation | This is normal. Do the exercise on paper. |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove account IDs and names first.
