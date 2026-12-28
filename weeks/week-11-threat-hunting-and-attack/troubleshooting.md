# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything. For errors in a query, see also [week 10](../week-10-siem-and-kql/troubleshooting.md#the-query-runner).

## `hunt.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `technique '' is not in attack.json` | The technique is empty or not in the list | Choose one from `attack.json`. It holds only techniques that this course uses. |
| `is retired. Use ...` | MITRE withdrew that ID | Use the new one |
| `name the sources that could answer the question` | `sources` is empty | Add a table, such as `[{"table": "AuditLogs"}]` |
| `No such file or directory` | The query file does not exist yet | Create the `.kql` file named in `query` |
| `the query uses ..., but the hunt does not name it` | A table in the query is missing from `sources` | Add it, so that its gaps are checked |
| `there are gaps, so nobody can say that nothing happened` | Zero rows, and an empty day | The result is `not_assessed`. Name the gap in the notes. |
| `the query returns rows` | The result says that nothing was found | Report the rows, or improve the query if they are normal work |
| `the sources are complete, and the query returns nothing` | The result is `found` or `not_assessed` | Test the query without its last filter. If it works, write `nothing_found`. |
| `Expecting property name` or `Invalid \escape` | The JSON is not valid | Quotes inside text need a backslash: `\"` |
| `explain the result in 'notes'` | The notes are too short | Write one or two complete sentences |

## Queries on this data

| Symptom | Check |
| --- | --- |
| A nested field is always empty | Print the raw column first: `project RequestParameters` |
| `InitiatedBy.user` is empty | The change may have been made by an application. Look at the whole column. |
| Too many rows | Which of them are normal work? Say what makes them normal, and filter on that. |
| Times look wrong | All times are UTC. Harbourline and Larkfield are in the United Kingdom, so in December this is also local time. |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste real logs.
