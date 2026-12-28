# Theory: encryption, secrets, storage and databases

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. What encryption protects

| State | Protection | Stops | Does not stop |
| --- | --- | --- | --- |
| In transit | TLS | Someone listening on the network | An attacker at either end |
| At rest | Encrypted disks, buckets and databases | Someone with a stolen disk or a raw copy | Anyone who asks through an identity that is allowed |
| In use | Special hardware, rarely needed | Some attacks from the host | Faults in the application |

Encryption at rest is worth having, and often required. But the cloud decrypts data for any caller with permission, without asking why. When a role is stolen, encryption at rest does not help.

So the useful question is not "is it encrypted?" but **"who can cause it to be decrypted, and would we notice?"**

### Hashing is different

Encryption can be reversed with a key. A hash cannot be reversed. Store users' passwords as slow, salted hashes, with an algorithm made for passwords such as Argon2id. If a system can send you your old password, it stores it wrongly.

## 2. Keys

### Envelope encryption

A key service such as AWS KMS does not encrypt your files directly. It works in two layers:

```mermaid
flowchart LR
    subgraph KMS[Key service]
        M[Main key<br>never leaves]
    end
    A[Application] -->|1. give me a data key| M
    M -->|2. data key, plain and wrapped| A
    A -->|3. encrypt file, forget plain key| F[(File + wrapped key)]
    F -->|4. unwrap this key| M
```

Reading the diagram:

- **Components:** a main key inside the service, and a new data key for each object.
- **Trust boundary:** the key service. The main key does not cross it.
- **Controls:** the key policy decides who may ask in step 4, and each request is logged.
- **Dependency and failure:** if the key is disabled, deleted or refused, the data cannot be read. For attackers that is good. For you it is an outage, and after deletion it is permanent.

### Who controls the key

| Choice in AWS | You control | Suits |
| --- | --- | --- |
| Managed by the service, such as SSE-S3 | Nothing about the key | Data where the bucket's own permissions are enough |
| AWS managed key | Little. You cannot change its policy. | Simple use inside one account |
| Customer managed key | Policy, rotation, disabling, deletion | Sensitive data, sharing between accounts, separation of duties |

A customer managed key has a monthly charge and a charge for requests. Its real benefit is a **second permission**: the caller needs access to the data and to the key.

### Key policies

A KMS key policy differs from other policies in one important way: [it gives the account no access unless it says so](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html). The default policy names the account, which lets administrators grant use of the key through IAM. Without that statement, only the principals named in the key policy have access. If they are all deleted, the key cannot be managed.

**Separate managing from using.** The person who can change or delete the key should not also read the data, and the application should not be able to delete the key. The separation is not perfect, because someone who can change the policy can give themselves access. So alert on policy changes.

### Rotation of keys

[KMS rotates](https://docs.aws.amazon.com/kms/latest/developerguide/rotating-keys-enable.html) a customer managed key only if you turn this on. The default period is 365 days, and you can choose from 90 to 2,560. The key keeps its identity, old material stays available, and **existing data is not encrypted again**. Rotation limits how much data depends on one version. It does not repair stolen permissions.

## 3. Storage

Object storage is exposed by settings, not by clever attacks. In S3, access can come from:

- the bucket policy
- access control lists (ACLs), an older system that you should leave off
- the caller's IAM policy
- access points

New buckets are private and encrypted by default. They become public when someone changes something, usually to share one file quickly.

### Block Public Access

[Four settings](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) override mistakes in policies and ACLs:

| Setting | Effect |
| --- | --- |
| `BlockPublicAcls` | Refuses new public ACLs |
| `IgnorePublicAcls` | Ignores public ACLs that exist |
| `BlockPublicPolicy` | Refuses a new bucket policy that is public |
| `RestrictPublicBuckets` | Limits a bucket with a public policy to its own account and AWS services |

Two of them stop new mistakes, and two disarm old ones, so turn on all four, for the whole account. They do not delete the bad policy. If somebody turns them off, the bucket is public again.

A policy is "public" unless it grants access only to fixed values, such as a named role, an organisation ID or a VPC endpoint. While one statement is public, `RestrictPublicBuckets` blocks other accounts completely, even those with a proper statement of their own.

### More than secrecy

| Risk | Control |
| --- | --- |
| Deleted or overwritten by mistake or by ransomware | Versioning, and Object Lock for data that nobody may change |
| Read without encryption in transit | Deny when `aws:SecureTransport` is false |
| Copied by a stolen role | Limit to a VPC endpoint, and watch data events |
| Backups destroyed with the original | Keep a copy in another account |
| Kept for ever | Lifecycle rules. Data that you deleted cannot leak. |

### Azure and Google Cloud

| | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Object storage | S3 | Blob Storage | Cloud Storage |
| Block public access | Block Public Access | "Allow blob anonymous access", off | Public access prevention |
| Watch out for | Bucket policy with `*` | Account keys and long-lived shared access signatures | `allUsers` and `allAuthenticatedUsers` |
| Key service | KMS | Key Vault | Cloud KMS |

In Azure, a **storage account key** gives full access to the account's data and is not tied to a person. Prefer Entra ID, and disable shared keys where you can. A shared access signature is a link that carries its own permission. If it has a long life, treat it as a password.

## 4. Databases

Check these in any managed database:

1. **Reach:** no public address, and a rule that names only the application's group
2. **Identity:** a separate user for each application, with only the rights it needs. The master user is for emergencies.
3. **Encryption:** at rest, and TLS required by the server, not only offered
4. **Recovery:** automatic backups, protection from deletion, a copy elsewhere, and a **tested restore**
5. **Evidence:** logs of sign-ins and of changes to structure and rights
6. **Copies:** snapshots, exports and test databases. They hold the same data and usually have weaker protection.

An Amazon RDS database cannot be encrypted after it is created. You copy a snapshot with encryption and restore from it, which means planned downtime. Decide on encryption at the start.

## 5. Secrets

The best secret is one that does not exist. Ask in this order:

1. **Can identity replace it?** Roles, managed identities, OIDC federation and IAM sign-in to databases remove the stored password.
2. **Can it be short-lived?** Some tools create a database user for an hour and then remove it.
3. **If it must exist,** keep it in a secret store. Applications fetch it when they run, and each read is logged.

| Place | Problem |
| --- | --- |
| Source code | Stays in the history, and everyone with the code has it |
| Environment variable | Better, but it appears in crash reports and consoles |
| Container image | Everyone who can pull the image has it |
| Shared document | No record of who read it |
| Terraform state | Stored in plain text, even when marked sensitive. See week 8. |

### Rotation without an outage

Changing a password in one step breaks every application that still holds the old one. AWS Secrets Manager divides the work into [four steps](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_lambda-functions.html):

| Step | Action | Label |
| --- | --- | --- |
| Create | Save a new version | `AWSPENDING` |
| Set | Change the password in the database | |
| Test | Sign in with it | |
| Finish | Make it current | `AWSCURRENT` moves, and the old one becomes `AWSPREVIOUS` |

The order matters. If anything fails before the last step, applications still use a password that works.

With **one user**, there is a moment when running applications hold a password that no longer works. With **two users that take turns**, the old one keeps working until the next rotation. The price is a second user, a more powerful account that may change passwords, and a leaked password that survives one rotation.

Also plan for:

- characters that the database refuses. Amazon RDS does not accept `/`, `"`, `@` or a space in a master password.
- applications that read the secret only when they start
- a rotation that runs again after a failure
- logs that must never contain the secret

## Key points

- Ask who can cause decryption, not only whether data is encrypted.
- Keep managing a key apart from using it, and do not lock yourself out.
- Turn on all four public access settings, and still remove the bad policy.
- Snapshots, exports and test copies need the same care as the original.
- Save the new secret first, test it, then switch.
