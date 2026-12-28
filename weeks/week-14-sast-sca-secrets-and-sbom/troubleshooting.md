# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything. For the installation, see [week 13](../week-13-secure-sdlc-and-cicd/troubleshooting.md#installing-the-scanners).

## Semgrep

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Invalid rule schema` | A key is misspelled or in the wrong place | Compare the indentation with `rules/shell-true.yaml`. In taint mode there is no `pattern` on the first level. |
| The test says `missed lines` | The rule does not find a `ruleid` example | Test the sink alone with `pattern`, then add the source |
| The test says `incorrect lines` | The rule reports an `ok` example | Is a sanitizer missing? Does the sink match the parameters too? Use `focus-metavariable`. |
| No tests are found | The names differ | `my-rule.yaml` needs `my-rule.py` beside it |
| No findings at all | Wrong folder, or the rule was not loaded | Run it without `--quiet`, and read how many rules and files were used |
| It takes a long time | It looks for a new version | Run `export SEMGREP_ENABLE_VERSION_CHECK=0` |

## `gate.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `use an exact version` | A line such as `pillow>=10` | Write `pillow==13.0.0` |
| `the saved list says nothing about ...` | You added a package that is not in `advisories.json` | The gate cannot judge it. Do without it in this lab. |
| `Semgrep reported errors` | A file could not be read, often after an edit | Run `python -m py_compile` on the file |
| `Semgrep scanned no files` | The path is wrong | Run the scan in the lab folder |
| `Expecting value` for `code.json` | The scan did not write a result | Run it again without `2>/dev/null` |
| `no decision`, but you wrote one | The line number has changed since then | Read the new identifier. Then check that your reason is still true. |
| `is not in the findings any more` | You repaired it | Remove the decision |
| `attackers use this now` | It is in the KEV catalog | Repair it. There is no exception. |

## SBOM and Git

| Symptom | Check |
| --- | --- |
| `cyclonedx-py: command not found` | Repeat the `export PATH` line from week 13 |
| `git init` in part 3 changed the course repository | It did not, if you were in `practice`. Run `git rev-parse --show-toplevel` to see where you are. |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste a real secret.
