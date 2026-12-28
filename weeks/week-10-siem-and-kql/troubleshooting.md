# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The query runner

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No module named 'academy_common'` | The virtual environment is not active, or the shared package is not installed | Follow [getting started](../../docs/getting-started.md) |
| `No module named 'academy_common.kql'` | Your copy of the repository is older than week 10 | Run `git pull`. If that does not help, install the shared package again. |
| `there is no column named` | A spelling mistake, or an earlier line removed the column | Look in `data/schema.json`. After `project` and `summarize` only the named columns remain. |
| `types differ` | You compared text with a number | Write `"0"`, not `0` |
| `is not supported by this tool` | The operator exists in KQL, but not here | See the [list](../../shared/python/README.md#the-kql-runner). There is usually another way. |
| `write the kind of join` | The kind is missing | Write `join kind=inner` |
| `give each calculated column a name` | An expression has no name | Write `Hour = hourofday(TimeGenerated)` |
| `ingestion_time() works only before the columns are changed` | It comes after `project` or `summarize` | Move that line up |
| No rows, although you expect some | The time is wrong | Check `--now` and `ago()`. The lab data is from 7 December 2026. |

## `test_rules.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `the result needs the column` | Your query no longer returns the entity | Keep that column in `project` or after `by` |
| `'every' is longer than 'lookback'` | There would be gaps | Make the lookback at least as long |
| `is outside the range that Sentinel allows` | Less than 5 minutes or more than 14 days | Choose another way to find it |
| 0 alerts, and no error | The window is shorter than the delay, or a filter is wrong | Run the query alone, at a time just after the attack |
| The same entity in every run | The lookback is long | This is normal for rules that count. Shorten it, or explain it. |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste real logs.
