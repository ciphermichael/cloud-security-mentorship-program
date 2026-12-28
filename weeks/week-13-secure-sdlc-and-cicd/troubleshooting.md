# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Installing the scanners

| Symptom | Cause | Fix |
| --- | --- | --- |
| `zizmor: command not found` | The folder is not in your `PATH` | Repeat the `export` line from the [setup](lab-guide.md#setup), in the root of the repository |
| `Semgrep does not provide Intel macOS binaries` | You installed a newer version by hand | Use `requirements-scanners.lock`. It holds the last version that runs on Intel Macs. |
| `Failed to register segfault signal handler!` | A known message of this Semgrep version on some Macs | Ignore it |
| `python: No module named yaml` | The wrong environment is active | Activate `.venv`, not `.venv-scanners` |

## `simulate.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `the simulator does not know ${{ ... }}` | It supports only the values that this lab needs | Use one of `github.ref`, `github.ref_name`, `github.event_name`, `github.head_ref`, the title, `secrets` and `env` |
| `the simulator does not know the condition` | Only `==`, `!=` and `&&` are supported, with single quotes | Write `github.event_name == 'push'` |
| `` `needs` names a job that does not exist `` | A spelling mistake, or two jobs wait for each other | Compare the names of the jobs |
| `the files do not have the expected form` | A key is missing or in the wrong place | Compare the indentation with the examples in the theory |
| `it was not deployed` for the good change | You closed the gate too far | Read the line below it. It says where the pipeline stopped. |
| `AWS refuses the role for repo:...` | The trust policy does not match | Compare the text with your `sub`, character by character |
| `may not use the environment` | The branches in `settings.json` do not include `main` | Correct the list |

## On GitHub

| Symptom | Check |
| --- | --- |
| A workflow does not start | Is the file on the branch, in `.github/workflows`? Is the event blocked by a policy? See the insights of Actions policies. |
| `Resource not accessible by integration` | The job needs one more permission. Add only that one. |
| A required check waits for ever | The name of the check in the branch rule differs from the name of the job |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste a real secret or a log that contains one.
