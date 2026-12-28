# Troubleshooting

Read a Python traceback from the bottom: the last line names the error, and the line above shows where it happened. Then search this page.

## Setup

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No module named pytest` | The virtual environment is not active | Run `source .venv/bin/activate` from the repository root |
| `No module named 'academy_common'` | The shared package is not installed | Repeat the last install command in [getting started](../../docs/getting-started.md) |
| `No module named 'signins'` | You are in another folder | Run pytest from the folder that holds `signins.py`, with `python -m pytest` |
| `ModuleNotFoundError` for a standard module | Your own file has the same name, such as `json.py` | Rename your file |

## Reading data

| Symptom | Cause | Fix |
| --- | --- | --- |
| `JSONDecodeError: Extra data` | You used `json.load` on a file of JSON lines | Read the file line by line |
| `can't compare offset-naive and offset-aware datetimes` | One time has a zone and the other does not | Reject times without a zone when you read them |
| `Invalid isoformat string` | The text is not an ISO date | Catch `ValueError` and report the record as an error |
| `UnicodeDecodeError` | The file is not UTF-8 | Treat it as a file that cannot be read, and give exit code 2 |
| Failed sign-ins are counted as successes | `success` was text, not true or false | Check the type |

## Tests

| Symptom | Cause | Fix |
| --- | --- | --- |
| `collected 0 items` | The file or function name does not begin with `test_` | Rename it |
| A test hangs | It really sleeps, or a loop never ends | Pass a false `sleep`, and check the loop's exit |
| A test passed yesterday and fails today | It uses the real date | Pass a fixed date |
| `IndexError: pop from empty list` in `FakeApi` | The code asked for more pages than you prepared | Decide whether the code or the test is wrong |

## The acceptance checker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `the output is not the JSON list` | You printed other text to standard output | Send messages to `sys.stderr` |
| `Object of type date is not JSON serializable` | A date is in the evidence | Convert it with `isoformat()` |
| `a failed check needs a remediation` | `Finding` requires advice for each failure | Add a `remediation` |
| `the note column was printed` | A whole row appears in the output or an error | Use only the fields that you need |
| `expected exit code 2, got 1` | Python stopped with a traceback | Catch the error and return 2 |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove real names and key IDs first.
