# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Keys

- **Core:** [AWS KMS default key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)
- [Automatic key rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotating-keys-enable.html)
- [Google Cloud: envelope encryption](https://docs.cloud.google.com/kms/docs/envelope-encryption)
- [OWASP: password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

## Storage

- **Core:** [Blocking public access to S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Security best practices for S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)
- [Azure: security recommendations for Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/security-recommendations)
- [Google Cloud: public access prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention)

## Secrets

- **Core:** [Rotation functions in AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_lambda-functions.html)
- **Core:** [OWASP: secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [Azure Key Vault: secure your secrets](https://learn.microsoft.com/en-us/azure/key-vault/secrets/secure-secrets)

## Databases

- [Security in Amazon RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.html)
- [Encrypting RDS resources](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html)

## Attack techniques

- [MITRE ATT&CK T1530: data from cloud storage](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1486: data encrypted for impact](https://attack.mitre.org/techniques/T1486/)

## Going further

- Read [`check_rotation.py`](../../labs/week-07-data-protection/check_rotation.py). It fails each call in turn. Where else could you use this way of testing?
