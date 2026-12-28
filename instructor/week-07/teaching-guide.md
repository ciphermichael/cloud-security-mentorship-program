# Teaching guide: week 7, encryption, secrets, storage and databases

For the mentor. The learner material is in [week 7](../../weeks/week-07-encryption-secrets-and-data/README.md).

## What learners should leave with

They ask who can cause decryption, and they change secrets in an order that survives failure. If time is short, protect these two outcomes and drop the rest.

## Before the session

- Do the whole lab yourself. Write `rotate.py` without the worked answer.
- Ask learners to finish theory sections 1 to 3 and lab part 1.
- Remind them to use only the synthetic data. Never look at a real organisation's buckets, even if they are public.

## Session plan: 90 minutes

| Time | Activity |
| --- | --- |
| 0-10 | Ask: "Our data is encrypted. What can still go wrong?" Collect answers. |
| 10-25 | Demonstration: hidden exposure, described below |
| 25-45 | Pairs repair the bucket and key policies |
| 45-55 | Compare: who can manage the key, and who can use it? |
| 55-80 | Act out a rotation, described below |
| 80-90 | Each learner names one secret at work or at home that could be removed |

## Demonstration: hidden exposure

1. Show the original bucket policy. Ask whether the tickets are public.
2. Run `python access.py storage` and point to D1. It is denied. Ask why.
3. Ask what happens to a file that was uploaded without the KMS key.
4. Turn on the four settings. The partner is now blocked too. Let learners explain it.

## Activity: act out a rotation

Give people these roles: the secret store, the database, a running application, a new application and the rotation. Use cards for passwords.

1. Act out `rotate_naive.py`. Stop after the database has changed and say, "The network has failed." Ask each person what they can do.
2. Act out the version with two users, and stop at each step in turn. The applications should always have a card that works.
3. Say that the first password has leaked. Ask whether one rotation is enough.

## Where learners struggle

| Difficulty | How to help |
| --- | --- |
| They think encryption is access control | Return to the last line of lab part 1 |
| They forget the key when access is denied | Draw two doors, one for the bucket and one for the key |
| They think that the account statement in a key policy gives everyone access | Explain that it allows IAM to decide, and does not itself grant |
| They think that rotation limits a leak at once | Use the cards again |
| They delete the bad policy without asking who uses it | Ask who will telephone tomorrow |

## Discussion questions

- Is a customer managed key worth its cost for a public website?
- How often should a password be rotated if there is no sign of a leak?
- Is it ever right to delete a key on purpose?

There is no single right answer. Look for reasoning about recovery, cost and who is affected.

## Marking

- Run the original requests, then your own. Try a different role in the laboratory's account, a different VPC endpoint, and requests without TLS.
- Read the key policy for the constraints. The checker does not enforce them.
- In the audit, one bucket could not be read. Only `NOT_ASSESSED` is right for it.
- In the rotation plan, imagine the failure of each step. If the plan does not say what to do, it is not finished.
- Always hold the short discussion in the [rubric](../../weeks/week-07-encryption-secrets-and-data/assessment-rubric.md). It shows whether the learner understands their work.

## Extension

- Ask stronger learners to write the same rotation for one user, and to state honestly which check it cannot pass.
- Ask them to design an alert for changes to the key policy. This prepares them for week 9.

## Support for learners who are behind

Let them do lab parts 1 and 2 this week, and the first part of the assignment. Agree a date for the rotation. They need the bucket policy before week 8.
