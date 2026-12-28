# Lab guide: protect the booking data

<!-- lab: labs/week-07-data-protection -->

Harbourline stores tickets in S3 and bookings in a database. A ferry partner needs a few shared files. The security questionnaire from week 6 continues: "Is customer data encrypted? Who can read it? How often do you change database passwords?" You will find out what the honest answers are, and improve them.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | See what encryption does and does not do | None | Free |
| 2 | Repair access to a bucket and its key | None | Free |
| 3 | Review three databases | None | Free |
| 4 | Rotate a password without an outage | None | Free |

Everything runs on your computer and contacts no cloud service. The commands and outputs are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. From the repository root:

```bash
cd labs/week-07-data-protection
```

## Part 1: see what encryption does and does not do

`envelope.py` is a small model of a cloud key service. Read it first. It is about 80 lines long.

**1. Encrypt, then try four attacks.** Predict the result of each before you run this.

<!-- run -->

```bash
python - <<'PY'
from envelope import KeyService, KeyServiceError, decrypt, encrypt, tamper

service = KeyService()
ticket = encrypt(service, b"Maya, Harwich to Hook", context="booking=8841")
print("stored text is readable:", b"Maya" in ticket.ciphertext)

def attempt(name, action):
    try:
        print(f"{name}: {action().decode()}")
    except KeyServiceError as error:
        print(f"{name}: refused, {error}")

attempt("the application", lambda: decrypt(service, ticket, "booking=8841"))
attempt("changed data", lambda: decrypt(service, tamper(ticket), "booking=8841"))
attempt("moved to another booking", lambda: decrypt(service, ticket, "booking=1"))
service.enabled = False
attempt("key disabled", lambda: decrypt(service, ticket, "booking=8841"))
service.enabled = True
attempt("an attacker using the application's role", lambda: decrypt(service, ticket, "booking=8841"))
PY
```

<!-- output -->

```text
stored text is readable: False
the application: Maya, Harwich to Hook
changed data: refused, the data or its context was changed
moved to another booking: refused, the data or its context was changed
key disabled: refused, the key is disabled
an attacker using the application's role: Maya, Harwich to Hook
```

The last line is the most important. Encryption did not fail. The key service did what it was asked by an identity that was allowed to ask.

**2. Rotate the main key.**

<!-- run -->

```bash
python - <<'PY'
from envelope import KeyService, decrypt, encrypt

service = KeyService()
old = encrypt(service, b"written before", context="demo")
service.rotate()
new = encrypt(service, b"written after", context="demo")
print("versions:", old.key_version, new.key_version)
print(decrypt(service, old, "demo").decode(), "|", decrypt(service, new, "demo").decode())
PY
```

<!-- output -->

```text
versions: 1 2
written before | written after
```

**3. Answer in your notes.** Your main key was exposed yesterday. You rotate it. Which data is now safe, and what else must you do?

<details>
<summary>Answer</summary>

Only new data uses the new material. Old data is still protected by the exposed version, because rotation does not encrypt it again. You would need to create a new key, encrypt the old data again with it, and then disable the old one. You should also assume that anything the attacker could already copy has been read.

With a managed service such as AWS KMS, the key material does not leave the service, so this is rare. Exposed **permission to use** the key is far more common, and rotation does nothing about that.

</details>

## Part 2: repair access to a bucket and its key

The tickets are in an S3 bucket, encrypted with a KMS key. `storage/` holds the bucket policy, the key policy and the Block Public Access settings. `identities.json` lists what each role's own policy allows, and `requests.json` lists what should happen.

**1. See what is wrong.**

<!-- run -->

```bash
python access.py storage | grep -A 1 WRONG
python access.py storage | tail -n 1
```

<!-- output -->

```text
WRONG D2  The partner reads a customer's ticket
          allow: bucket and key allow it
WRONG D3  The reporting role reads a ticket
          allow: bucket and key allow it
WRONG D4  The key administrator reads a ticket
          allow: bucket and key allow it
WRONG D5  The booking application reads without TLS
          allow: bucket and key allow it
WRONG D6  The partner deletes a shared file
          allow: bucket allows it
WRONG D7  An unknown account reads a shared file
          allow: bucket and key allow it
4 of 10 decisions are correct.
```

**2. Look at D1 as well.** The bucket policy lets anyone do anything, yet D1 is correct. Run `python access.py storage | grep -A 1 D1`. What saved the tickets? What would happen to a file that somebody uploads with S3's default encryption instead?

<details>
<summary>Answer</summary>

The key saved them. A caller with no identity cannot use a KMS key, so S3 cannot decrypt the object for them. A file encrypted with S3's own managed keys needs no separate key permission, so everyone could read it. The bucket is public, and one control is hiding it. An assessment must report that.

</details>

**3. Repair the three files.** Do not edit `identities.json` or `requests.json`. Work in this order, and run the checker after each step:

1. Turn on all four settings in `public-access-block.json`. Which requests change, and which does **not** become correct for the partner?
2. Give the partner a statement of their own, with only the action and folder they need.
3. Deny requests without TLS. The key is `aws:SecureTransport`.
4. Rewrite the key policy: one role manages the key, and others use it.

<details>
<summary>One way to do it</summary>

<!-- file: storage/public-access-block.json -->

```json
{
  "BlockPublicAcls": true,
  "IgnorePublicAcls": true,
  "BlockPublicPolicy": true,
  "RestrictPublicBuckets": true
}
```

<!-- file: storage/bucket-policy.json -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PartnerReadsSharedFiles",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::444455556666:role/ferry-partner"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::harbourline-tickets/partner/*"
    },
    {
      "Sid": "RequireTls",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::harbourline-tickets",
        "arn:aws:s3:::harbourline-tickets/*"
      ],
      "Condition": {
        "Bool": {
          "aws:SecureTransport": "false"
        }
      }
    }
  ]
}
```

<!-- file: storage/key-policy.json -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AdministratorsManageButDoNotUse",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::111122223333:role/key-admin"
      },
      "Action": [
        "kms:Describe*",
        "kms:Get*",
        "kms:List*",
        "kms:Put*",
        "kms:EnableKeyRotation",
        "kms:DisableKey",
        "kms:ScheduleKeyDeletion",
        "kms:CancelKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ApplicationUsesTheKey",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::111122223333:role/booking-api"
      },
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "*"
    },
    {
      "Sid": "PartnerDecryptsSharedFiles",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::444455556666:role/ferry-partner"
      },
      "Action": "kms:Decrypt",
      "Resource": "*"
    }
  ]
}
```

<!-- run -->

```bash
python access.py storage | tail -n 1
```

<!-- output -->

```text
10 of 10 decisions are correct.
```

After step 1 the partner is blocked completely, even from shared files. While any statement in the policy is public, `RestrictPublicBuckets` refuses all other accounts. Removing the public statement brings back the partner's proper access.

This key policy leaves out the account itself, so no IAM policy can grant use of the key. That is strict. If the `key-admin` role were deleted, you would need AWS Support to recover the key. Many teams keep the account statement and control use through IAM. Know which you chose.

</details>

**4. Explain D3 and D4.** The reporting role may use every S3 action, and the key administrator may use every KMS action. Why can neither read a ticket now?

## Part 3: review three databases

`data/databases.json` describes three PostgreSQL databases, in the style of the AWS command line.

Read it and list the problems. For each, write the evidence, what could happen, and the repair. Then put the databases in order of urgency.

<details>
<summary>What a good review includes</summary>

1. **booking-prod is first.** It is publicly accessible, has no automatic backups (retention 0) and can be deleted without protection. `PubliclyAccessible` gives it a public address. Whether it can be reached also depends on routes and rules, which are not in this file, so check them today. Turn on backups **before** you change anything else.
2. **booking-test** was restored from production, so it probably holds real customer data without encryption, and test systems have more users. Remove or mask the data. You cannot switch on encryption for an existing database. Take a snapshot, copy it with encryption, and restore from the copy.
3. **reports** is the best of the three. Use it as the model for the others. It has one zone, which may be acceptable for reports.

All three rely on a master user. Applications should have their own users with fewer rights.

**Not assessed:** security groups, routes, database users and their rights, logging, and whether a backup has ever been restored. A backup that has never been restored is a hope, not a control.

</details>

## Part 4: rotate a password without an outage

`rotate_naive.py` changes the password in the database and then saves it. Read it. It looks reasonable.

**1. Test it.**

<!-- run -->

```bash
python check_rotation.py rotate_naive.py
```

<!-- output -->

```text
FAIL a normal rotation causes no outage
       a running application that cached the old secret is locked out
FAIL a failure at any step causes no outage
       failure at call 3: a new application cannot sign in with the current secret
FAIL running it again finishes the work
       after a failure at call 1: a running application that cached the old secret is locked out
FAIL a password that does not work is never promoted
       a new application cannot sign in with the current secret
FAIL three rotations in a row work
       ValueError: a running application that cached the old secret is locked out
0 of 5 checks pass.
```

The second failure is the worst. The password changed in the database, and then saving it failed. Nobody knows the password any more.

**2. Write `rotate.py`** that passes all five checks. The note at the top of `check_rotation.py` lists what you may call. Two ideas are enough:

- **Take turns between two users.** `booking_a` and `booking_b` have the same rights. Change the one that is not in use.
- **Follow four steps:** create a pending secret, set it in the database, test it, and only then finish by promoting it.

```mermaid
sequenceDiagram
    participant R as Rotation
    participant S as Secret store
    participant D as Database
    Note over S: current is booking_a
    R->>S: 1. Create: save booking_b as pending
    R->>D: 2. Set: change booking_b's password
    R->>D: 3. Test: sign in as booking_b
    R->>S: 4. Finish: make booking_b current
    Note over D: booking_a still works for applications that cached it
```

<details>
<summary>One way to do it</summary>

<!-- file: rotate.py -->

```python
"""Rotate a database password by taking turns between two users."""

USERS = ("booking_a", "booking_b")
REFUSED = '/"@ '  # Characters that the database does not accept


class RotationError(Exception):
    pass


def rotate(store, database):
    current = store.get("AWSCURRENT")
    if not database.can_sign_in(**current):
        raise RotationError("the current secret does not work, so stop and investigate")

    # Create: save the new password before anything uses it.
    pending = store.get("AWSPENDING")
    if pending is None:
        other = USERS[1] if current["user"] == USERS[0] else USERS[0]
        store.put_pending(other, store.random_password(exclude=REFUSED))
        pending = store.get("AWSPENDING")

    # Set: change only the user that no application is using.
    database.set_password(**pending)

    # Test: prove that it works.
    if not database.can_sign_in(**pending):
        raise RotationError("the new password does not work, so it was not promoted")

    # Finish: applications now receive the new secret.
    store.promote()
```

</details>

<!-- run -->

```bash
python check_rotation.py rotate.py
```

<!-- output -->

```text
ok   a normal rotation causes no outage
ok   a failure at any step causes no outage
ok   running it again finishes the work
ok   a password that does not work is never promoted
ok   three rotations in a row work
5 of 5 checks pass.
```

**3. Answer in your notes:**

1. Why is the pending secret saved **before** the database is changed?
2. Remove the test step. Which check fails?
3. The password of `booking_a` has leaked. You run one rotation. Is the leaked password now useless?

<details>
<summary>Answers</summary>

1. If the next step fails, the password is still recorded, so running the rotation again can finish the work.
2. "A password that does not work is never promoted." The database accepted the change without an error, but the password did not work.
3. **No.** One rotation moves applications to `booking_b` and leaves `booking_a` working. In an emergency, rotate twice, with time between for applications to change, or lock the leaked user at once and accept the outage. Then check what it was used for.

</details>

## Clean up

Copy your work to your portfolio repository. Then delete `rotate.py` and run `git restore storage`.

## Evidence to keep

- Your predictions and answers for part 1
- Your three policy files, the output showing 10 of 10, and your answer about D1
- Your database review, in order of urgency
- Your `rotate.py`, the output showing 5 of 5, and your answers

## Further challenges

- Add a dry-run option to `rotate.py` that says what it would do and changes nothing.
- Add a rule for `aws:SourceVpce` to the bucket policy, so that the booking application must use the endpoint from week 6. How would you avoid locking yourself out?
- Compare this rotation with a database that accepts IAM authentication. Which secrets disappear, and which remain?
