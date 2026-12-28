# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## AWS

- **Core:** [How AWS evaluates requests](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
- **Core:** [Security best practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [Passing a role to a service](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [Roles for OIDC federation, including GitHub](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html)
- [Credential reports](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html)
- [Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html): every action, resource type and condition key

## Azure

- **Core:** [Best practices for Azure RBAC](https://learn.microsoft.com/en-us/azure/role-based-access-control/best-practices)
- **Core:** [Azure roles and Microsoft Entra roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/rbac-and-directory-admin-roles)

## Google Cloud

- **Core:** [Roles overview](https://docs.cloud.google.com/iam/docs/roles-overview)
- [Best practices for service accounts](https://docs.cloud.google.com/iam/docs/best-practices-service-accounts)

## Standards

- [Security Hub controls for IAM](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html), with CIS and NIST mappings
- [NIST SP 800-63B: authentication](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [MITRE ATT&CK T1078.004: cloud accounts](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1098: account manipulation](https://attack.mitre.org/techniques/T1098/)

## Going further

- Read the [source of project 02](../../projects/02-aws-iam-assessment/README.md). Start with `policy.py`, then the tests.
- Write down three limits of `evaluate.py` and find the AWS documentation for each.
