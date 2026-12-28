# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Terraform

- **Core:** [Manage sensitive data](https://developer.hashicorp.com/terraform/language/manage-sensitive-data)
- **Core:** [Tests](https://developer.hashicorp.com/terraform/language/tests)
- [S3 backend, with locking](https://developer.hashicorp.com/terraform/language/backend/s3)
- [azurerm backend](https://developer.hashicorp.com/terraform/language/backend/azurerm) and [gcs backend](https://developer.hashicorp.com/terraform/language/backend/gcs)

## Pipelines

- **Core:** [GitHub OIDC reference, with subject formats](https://docs.github.com/en/actions/reference/security/oidc)
- [Configuring OIDC in AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
- [The SecurityAudit policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html)

## Logging

- **Core:** [Bucket policy for CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html)
- [Trails for an organisation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html)
- [Log file validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
- [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [Azure activity log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [Azure immutable blob storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview)
- [Google Cloud audit logs](https://docs.cloud.google.com/logging/docs/audit)

## Attack techniques

- [MITRE ATT&CK T1685: disable or modify tools](https://attack.mitre.org/techniques/T1685/)
- [MITRE ATT&CK T1552: unsecured credentials](https://attack.mitre.org/techniques/T1552/)

## Going further

- Read the tests in [`log-archive`](../../labs/week-08-terraform-baseline/log-archive/tests/log_archive.tftest.hcl). Which condition would you add?
