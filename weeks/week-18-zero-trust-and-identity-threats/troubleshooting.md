# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The decision

| Symptom | Cause | Fix |
| --- | --- | --- |
| `it stops with KeyError: 'session'` | The request has no session, and this is allowed to happen | Use `request.get("session") or {}` |
| `it is denied: ...` for the crew with an own phone | You always check the device | Ask the policy first whether a managed device is needed |
| `can't compare offset-naive and offset-aware datetimes` | One time has no time zone | Do not remove it from the other. A time without a zone is not usable evidence. |
| `there is no reason for the log` | You return `False` without a text | Fill `reasons` |
| A good request is denied since yesterday | You compare with the real clock | Use `now`, which the function gets |

## The broker

| Symptom | Cause | Fix |
| --- | --- | --- |
| `it ends too early` | The time began with the request | Set `ends` in `approve()` |
| `expected asked, refused, approved, ...` | An event is missing, doubled or has another name | Write each event once, also when you refuse |
| `an emergency raises no alarm` | The entry in the log looks like any other | Add `alarm=True` |
| `it stops with KeyError: None` | `ask()` returned `None`, and `approve()` looks for it | `self.grants.get(number)`, and refuse |

## The rules

| Symptom | Cause | Fix |
| --- | --- | --- |
| `4 of 5 attacks found` after an improvement | Your exception is too large | Read the innocent and the real case side by side, and look for the difference |
| `impossible travel: eli` stays | The distance is small, and you divide by a very short time | Ask for a smallest distance too |
| `ValueError` for the date | Python is older than 3.11 | Use Python 3.12 |
| `error: ValueError: ... is not in the subpath` | The folder is not in the lab | Use `signins` or `assignment/signins` |

If you are still stuck, open an issue with the command, the full error and what you have tried. Never paste real sign-ins.
