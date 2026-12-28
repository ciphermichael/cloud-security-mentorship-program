# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## `check_coverage.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unknown source` | A name is spelled differently | Copy it from the list in the lab guide |
| `missing row or column` | A spreadsheet changed the headings | Restore the file with `git restore coverage.csv` and use a text editor |
| Correct source, still `FAIL` | `on_by_default` is wrong or empty | Use `yes` or `no` |

## `match.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Expecting ',' delimiter` | The JSON is not valid | Run `python -m json.tool rules/root-used.json` to find the line |
| `must be in square brackets` | A value is not in a list | Write `["Root"]`, not `"Root"` |
| `the operator ... is not supported` | A spelling mistake, or an operator that this tool does not cover | Compare with the list at the top of `match.py` |
| `$or needs a list of at least two patterns` | One pattern, or an object in place of a list | Write `"$or": [{...}, {...}]` |
| `missing rule or field 'root-used'` | A rule file was renamed | Restore the name |
| The rule matches nothing | One field is in the wrong place | Remove fields until it matches, then add them back one at a time |

## In a real account

| Symptom | Check |
| --- | --- |
| No event arrives | A trail exists and is logging. The rule is in the region where the event is recorded. |
| `List` and `Get` calls never match | Rules need the state for [read-only events](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) |
| The rule matches but no message comes | The target's policy must allow `events.amazonaws.com`. Look at the rule's failed invocations. |
| `BadRequestException` when you create a detector | A detector already exists. Do not delete it. Skip part 4. |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove account IDs and names first.
