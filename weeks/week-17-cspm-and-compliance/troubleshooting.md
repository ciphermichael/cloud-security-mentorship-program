# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The assessment tool

| Symptom | Cause | Fix |
| --- | --- | --- |
| `it stops with KeyError` | Your code expects an entry that is missing in this case | This is the point of the case. Use `.get()`, and report a gap. |
| `the status is 'pass'` for a missing region | You go through the evidence and not through the inventory | Begin with the inventory |
| `the coverage is 100%, not 50%` | "Not assessed" is counted as assessed | Divide the assessed by the applicable controls |
| `the fault is not reported` | The name of the resource has another form | Use `account/region/resource`, and leave the region out if there is none |
| `TypeError` for the date | Text and date are compared | Use `date.fromisoformat(text[:10])` |
| `error: cannot load` or `No such file` | The path is wrong | Run the command in `labs/week-17-posture` |

## The mapping

| Symptom | Cause | Fix |
| --- | --- | --- |
| `LOOK` for a field that you can defend | The checker knows only one or two good references | Write down your reason. This is a valid answer. |
| `0 of 20` after you filled in the file | The program that you used wrote semicolons | Save as CSV with commas, or edit the file as text |

## The evidence pack

| Symptom | Cause | Fix |
| --- | --- | --- |
| `the checksum of ... is wrong` | The file was opened and saved by another program, or the checksum belongs to another file | `git restore assignment/evidence`, and calculate it again |
| `look at 'population' again` | You counted something else than `controls.md` asks for | Read the column "Population" word for word |
| `look at 'failed' again` | Names differ, or one is missing | Use the names from the evidence files. Leavers are listed by account and not by person. |
| `error: ... is missing in the pack` | A field was deleted | Compare with the template |
| `'due' must be in the future` | The day of the assessment is 28 December 2026 | Choose a later date |

If you are still stuck, open an issue with the command, the full error and what you have tried. Do not post your results.
