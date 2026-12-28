# Assignment: protect patient data

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

**Larkfield Clinics** keeps patient records in S3, encrypted with a KMS key. A laboratory in another AWS account delivers results. An application reads and writes records from inside the VPC, and a backup role reads everything each night. The director has a simple question: "Who can read our patients' files?"

All the data is synthetic.

## 1. Repair the policies

The files are in `labs/week-07-data-protection/assignment`. At the start, 6 of 15 decisions are correct:

```bash
cd labs/week-07-data-protection
python access.py assignment
```

Edit `bucket-policy.json`, `key-policy.json` and `public-access-block.json` until all 15 are correct.

### Constraints

- Do not edit `identities.json`, `requests.json` or `access.py`.
- Do not name `*` as the principal in an allow statement.
- Do not use `kms:*` in the key policy.
- Somebody must still be able to manage the key.

Reviewers will also test your policies with requests you have not seen.

## 2. Audit the storage

`assignment/storage-inventory.json` describes five buckets. Write no more than two pages for the IT lead:

1. The answer to the director's question, from the **original** policies, in two sentences.
2. A table with a row for each bucket: status (`PASS`, `FAIL` or `NOT_ASSESSED`), evidence, risk and repair.
3. The three most urgent actions, in order, with what each could break and how to go back.
4. What you could not assess, and exactly what access you would ask for.

One bucket is meant to be public. Say how you would make that safe.

## 3. Plan a rotation

The records application uses one database user, `records`. Its password has not changed for three years and appears in a configuration file on two servers. Nobody knows what else uses it.

Write a plan of one to two pages:

1. How you find out who uses the password before you change anything.
2. The steps from today's situation to rotation with two users, with a check after each step.
3. **Recovery:** for each step, what you do if it fails.
4. What changes if you learn today that the password has leaked.
5. What would remove the need for this password altogether.

## Submission

Add a folder named `week-07` to your portfolio repository, on a branch with a pull request:

```text
week-07/
├── bucket-policy.json
├── key-policy.json
├── public-access-block.json
├── access-output.txt
├── storage-audit.md
├── rotation-plan.md
└── rotate.py, from the lab
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `access.py assignment` reports 15 of 15 with the original requests
- Every row in the audit has evidence, and gaps are not reported as passes
- Every step in the rotation plan has a check and a recovery
- No action could make patient data unreadable for ever
- No real data, credentials or account IDs appear
