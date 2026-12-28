# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** An attacker steals an application role that may read a bucket and use its key. What does encryption at rest do?

- A. It stops the attacker, because the data is encrypted
- B. Nothing. The service decrypts the data for that role.
- C. It slows the attacker down
- D. It alerts the owner

**2.** You turn on automatic rotation for a KMS key. What happens to files that were encrypted last year?

- A. They are encrypted again with the new material
- B. They can no longer be read
- C. They stay as they are, and the old material is kept to read them
- D. They are deleted after 90 days

**3.** A bucket policy has one statement for a partner's role and one for everyone. All four public access settings are on. What can the partner read?

- A. Everything in its own statement
- B. Nothing
- C. Everything in the bucket
- D. Only file names

**4.** Which step comes first in a safe rotation?

- A. Change the password in the database
- B. Save the new password as a pending version
- C. Delete the old password
- D. Restart the applications

**5.** How should an application store its users' passwords?

- A. Encrypted with KMS
- B. Encoded in Base64
- C. Hashed with a fast algorithm such as SHA-256
- D. Hashed with a slow, salted algorithm made for passwords

## Short answers

**6.** Why should the person who manages a key not be able to read the data?

**7.** A key policy names only one role, and that role was deleted. What is the problem?

## Scenarios

**8.** A developer restores the production database into the test account to investigate a fault. Name three risks and a better way.

**9.** A report says, "All buckets are encrypted, so storage is secure." Reply in two or three sentences.

## Troubleshooting

**10.** A role has `s3:GetObject` for a bucket, and the bucket policy does not deny it. Reading a file still gives `AccessDenied`. What do you check?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **B.** The role is allowed, so the service does its job. Limit what the role can reach, and watch how it is used.
2. **C.** Rotation affects new encryption. To encrypt old data again, you have to rewrite it.
3. **B.** While any statement is public, `RestrictPublicBuckets` blocks all other accounts. Remove the public statement, and the partner's own statement works again.
4. **B.** If a later step fails, the password is still recorded, and applications continue with the current one.
5. **D.** Passwords should not be recoverable. Fast hashes can be guessed at great speed.
6. It takes two people, or two stolen identities, to misuse the data. One who manages can prevent use but not read, and one who uses can read but not destroy the key. Because a manager can change the policy, changes must raise an alert.
7. Nobody can manage the key. KMS gives the account no access unless the policy names it, so you need AWS Support. Data stays readable only for those who still have access to use the key.
8. Real customer data is now in a place with more users and weaker controls. It may break privacy rules, and the copy may be forgotten. Use made-up or masked data. If the real data is essential, use a separate, restricted copy with an owner and an end date.
9. A model answer: "Encryption protects against stolen disks, but AWS decrypts for anyone who has permission. We also need to know who has access, whether any bucket is public, and whether we could recover deleted data."
10. The KMS key: does the role have `kms:Decrypt`, and does the key policy allow it? Then a condition such as a required VPC endpoint or TLS, an explicit deny in an SCP or boundary, and whether the object belongs to another account. If the role may not list the bucket, S3 also reports a missing file as access denied.

</details>
