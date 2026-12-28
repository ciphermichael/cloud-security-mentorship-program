# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## `check_playbook.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No such file or directory` | The playbook does not exist, or you are in another folder | Run it in `labs/week-12-incident-response` |
| `needs a function named ...` | `respond` or `rollback` is missing | Write both. While you work, `rollback` can return `"planned"`. |
| `it stopped with KeyError` | You read a field that is missing in one of the tests, often `approval` | Check that there is an approval before you read it |
| `it stopped with TypeError: 'NoneType'` | As above, `approval` is `None` | As above |
| `it did not raise Refused` | You returned a text instead | Use `raise Refused("...")`, after a line with the status `refused` |
| `it acted` | The check comes after the change, or is missing | Check scope and approval before the first change |
| `can't compare offset-naive and offset-aware datetimes` | One time has a zone and the other has not | Read both with `datetime.fromisoformat()`. The `Z` at the end is needed. |
| `it did not look at the state of the snapshots` | You never call `snapshot_state` | Call it after each `create_snapshot` |
| `with a good approval it should return 'contained'`, and a snapshot is the reason | You wait for `completed`. A new snapshot is `pending`. | Stop only on `error`. See the [theory](theory.md#evidence-comes-first-with-one-exception). |
| `... started and ... done in the audit log` | A change is outside `with audit.step(...)` | Put each change in its own step |
| `failed, and it still returned` | An `except` hides the error | Remove it, or raise the error again |
| `failed, and rollback did not restore the start` | The way back was saved too late, or the rollback expects that everything had worked | Save it before the change, and let the rollback check what is there |
| `after two runs, rollback did not restore the start` | The second run replaced the saved state | Save only if there is no note yet |

## The drill

| Symptom | Check |
| --- | --- |
| `result: planned`, but you wanted a change | Add `--apply` |
| Your `print` lines do not appear | The tools hide them. Use `audit.write(...)`. |
| Results are the same each time | Correct: every run starts with a new pretend account |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never describe a real incident in a public issue.
