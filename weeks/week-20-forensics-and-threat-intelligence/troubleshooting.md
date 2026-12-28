# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The collector

| Symptom | Cause | Fix |
| --- | --- | --- |
| `FAIL each file is copied, also from a folder` | The folder `web` does not exist in the case | Create the parent folder of each copy |
| `'started' is missing in the manifest` | A field has another name | Use the names in part 1, step 3 |
| `FAIL person, start, end and each reading time in UTC` | `datetime.now()` has no zone, or `finished` was taken too early | Use `datetime.now(UTC)`, and take `finished` after the last copy |
| `FAIL an existing case is not touched` | `mkdir(exist_ok=True)`, or the exit code is 1 | Let `mkdir()` fail, and return 2 |
| `FAIL verify: an added file is noticed` | You only look at the files in the manifest | Compare the two lists of names in both directions |
| `File exists: 'my-case'` | You collected before | This is right. Use a new name, or remove your old practice case. |

## Digests and timeline

| Symptom | Cause | Fix |
| --- | --- | --- |
| `last digest: not as in the notebook` | A digest was changed or deleted, or a character of the checksum is missing | Copy the checksum again. If it stays, it is a finding. |
| `the following arguments are required: --last` | The tool wants the checksum from the notebook | Without it, the end of the chain proves nothing |
| `LOOK siem: 0 of 5 times` | The records have a zone, and your program replaces it | Only add a zone if there is none. Then use `astimezone(UTC)`. |
| `LOOK jump: 0 of 4 times` | The clock was wrong | Add `true` minus `shown` |
| `can't compare offset-naive and offset-aware datetimes` | Some of your times have a zone and some do not | Every return value of `utc` needs the zone UTC |

## Statements

| Symptom | Cause | Fix |
| --- | --- | --- |
| `think about the status again` | The evidence shows more or less than you think | Ask, "What would I see if this were wrong?" |
| `does not show this directly: s1` | The record belongs to the story, but it does not show this sentence, or it is a copy | Choose the records with which you would convince a doubter |
| `name records from 2 source(s)` | Both records come from the same source | Look for a sensor, a metric or a log of another system |
| `the file must hold S1, S2, ...` | A line is missing | Compare with the first version of the file |

## Intelligence and rules

| Symptom | Cause | Fix |
| --- | --- | --- |
| `TypeError` in a case | A time without a zone | `datetime.fromisoformat` keeps the zone. Do not remove it. |
| `no macro and no field of these events: container` | The check tool knows only a part of Falco | Use the fields that you see in `runtime.jsonl` |
| `unknown here: glob` | The same reason | Use `startswith`, `contains` or `endswith` |
| `Cannot connect to the Docker daemon` | Docker is not running | Leave out this step. The checks work without it. |

If you are still stuck, open an issue with the command, the full error and what you have tried.
