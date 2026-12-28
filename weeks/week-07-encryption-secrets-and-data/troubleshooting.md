# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## Encryption lab

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No module named 'cryptography'` | The virtual environment is not active | Run `source .venv/bin/activate` from the repository root |
| `No module named 'envelope'` | You are in another folder | Go to `labs/week-07-data-protection` |
| `the data or its context was changed` | The context differs from the one used to encrypt | Use exactly the same text |

## `access.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Expecting ',' delimiter` | The JSON is not valid | Run `python -m json.tool storage/bucket-policy.json` to find the line |
| `a field is missing: 'Principal'` | A statement has no principal | Resource policies always need one |
| `unsupported condition operator` | The model does not cover it | Use `Bool`, `StringEquals` or `StringNotEquals` |
| `needs its four settings, true or false` | A setting is missing, or is in quotes | Write `true`, not `"true"` |
| A3 fails with `Block Public Access` | A statement in the policy is still public | Give the partner a statement that names their role |
| `no permission for the key` for a request that must work | The key policy does not name the caller | Reading needs `kms:Decrypt`. Saving needs `kms:GenerateDataKey`. |
| `explicit deny in the bucket policy` everywhere | A deny has the wrong condition | Deny TLS when `aws:SecureTransport` is `"false"` |

## `check_rotation.py`

| Symptom | Cause | Fix |
| --- | --- | --- |
| `has no attribute 'rotate'` | The function has another name | Define `rotate(store, database)` |
| `contains a character that the database refuses` | The password contains `/`, `"`, `@` or a space | Use the `exclude` argument |
| `a running application ... is locked out` | You changed the user that is in use | Change the other user |
| `there is no pending version to promote` | You promoted before saving | Follow the four steps in order |
| Only "running it again" fails | The second run ignores a pending version left by the first | Look for `AWSPENDING` before you create a new one |

## In a real account

| Symptom | Check |
| --- | --- |
| `AccessDenied` for a file | The [answer to question 10](knowledge-check.md#answers) lists the order |
| `MalformedPolicy: Invalid principal` | The role in the policy does not exist or was deleted |
| You locked yourself out of a bucket | An administrator of the account can often delete the bucket policy as the root user. Test deny statements on an empty bucket first. |
| A key is "pending deletion" | Cancel the deletion before the waiting period ends |

If you are still stuck, open an issue with the command, the full error and what you have tried. Remove account IDs and names first.
