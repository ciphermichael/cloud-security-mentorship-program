# AWS IAM assessment

- Subject: AWS account 111122223333
- Generated: 2026-12-01T09:00:00+00:00
- Score: 67.6%. Coverage: 97.4%. Failed: 0 critical, 7 high, 5 medium, 0 low. INCOMPLETE: some checks could not be assessed.

| Status | Severity | Check | Resource | Description | Remediation |
| --- | --- | --- | --- | --- | --- |
| FAIL | HIGH | IAM-03 | arn:aws:iam::111122223333:user/ben.dev | This user can sign in to the console without MFA. | Require MFA, or replace the user with single sign-on. |
| FAIL | HIGH | IAM-06 | arn:aws:iam::111122223333:policy/LegacyBatchAccess | This policy allows all, or nearly all, actions on every resource. | Replace wildcards with the actions and resources the workload uses. |
| FAIL | HIGH | IAM-07 | arn:aws:iam::111122223333:user/alice.ops | This user has AdministratorAccess through group platform-admins. | Remove standing administrator access and use an approved, time-limited role. |
| FAIL | HIGH | IAM-08 | arn:aws:iam::111122223333:policy/TeamSelfService | This policy allows privilege escalation on a broad scope: iam:AttachUserPolicy. | Limit the resource ARNs. For iam:PassRole, also set iam:PassedToService. |
| FAIL | HIGH | IAM-08 | arn:aws:iam::111122223333:user/ci-deploy \(inline deploy\) | This policy allows privilege escalation on a broad scope: iam:PassRole. | Limit the resource ARNs. For iam:PassRole, also set iam:PassedToService. |
| FAIL | HIGH | IAM-10 | arn:aws:iam::111122223333:role/github-deploy | The trust for token.actions.githubusercontent.com does not limit which workload can use this role. | Add a condition on the provider's sub claim that names the repository or workload. |
| FAIL | HIGH | IAM-11 | account/111122223333/eu-west-2 | eu-west-2 has no active external access analyzer. | Create an external access analyzer in every region you use. |
| FAIL | MEDIUM | IAM-04 | arn:aws:iam::111122223333:user/ben.dev \(key 1\) | This key is 412 days old. The limit is 90. | Replace the key with a role. If that is not possible, rotate it. |
| FAIL | MEDIUM | IAM-04 | arn:aws:iam::111122223333:user/ci-deploy \(key 1\) | This key is 731 days old. The limit is 90. | Replace the key with a role. If that is not possible, rotate it. |
| FAIL | MEDIUM | IAM-05 | arn:aws:iam::111122223333:user/dana.contractor \(password\) | This credential was last used 203 days ago. The limit is 45. | Confirm with the owner, deactivate the credential, then delete it. |
| FAIL | MEDIUM | IAM-07 | arn:aws:iam::111122223333:role/break-glass | This role has AdministratorAccess. Confirm it is an approved admin role. | Remove standing administrator access and use an approved, time-limited role. |
| FAIL | MEDIUM | IAM-09 | arn:aws:iam::111122223333:role/vendor-monitoring | Trusted without a condition: 444455556666. | Confirm the account is approved. Require sts:ExternalId for a third party or aws:PrincipalOrgID for your organisation. |
| NOT\_ASSESSED | HIGH | IAM-11 | account/111122223333/us-east-1 | Could not list analyzers in us-east-1: AccessDeniedException. | - |
| PASS | CRITICAL | IAM-01 | account/111122223333/root | The root user has MFA. | - |
| PASS | CRITICAL | IAM-02 | account/111122223333/root | The root user has no access key. | - |
| PASS | HIGH | IAM-03 | arn:aws:iam::111122223333:user/alice.ops | This console user has MFA. | - |
| PASS | HIGH | IAM-03 | arn:aws:iam::111122223333:user/chidi.finance | This console user has MFA. | - |
| PASS | HIGH | IAM-03 | arn:aws:iam::111122223333:user/dana.contractor | This console user has MFA. | - |
| PASS | HIGH | IAM-06 | arn:aws:iam::111122223333:policy/BookingDataAccess | This policy does not allow every action on every resource. | - |
| PASS | HIGH | IAM-06 | arn:aws:iam::111122223333:policy/FinanceReportsRead | This policy does not allow every action on every resource. | - |
| PASS | HIGH | IAM-06 | arn:aws:iam::111122223333:policy/TeamSelfService | This policy does not allow every action on every resource. | - |
| PASS | HIGH | IAM-06 | arn:aws:iam::111122223333:role/vendor-monitoring \(inline metrics\) | This policy does not allow every action on every resource. | - |
| PASS | HIGH | IAM-06 | arn:aws:iam::111122223333:user/ci-deploy \(inline deploy\) | This policy does not allow every action on every resource. | - |
| PASS | HIGH | IAM-07 | arn:aws:iam::111122223333:user/ben.dev | This user does not have AdministratorAccess. | - |
| PASS | HIGH | IAM-07 | arn:aws:iam::111122223333:user/chidi.finance | This user does not have AdministratorAccess. | - |
| PASS | HIGH | IAM-07 | arn:aws:iam::111122223333:user/ci-deploy | This user does not have AdministratorAccess. | - |
| PASS | HIGH | IAM-07 | arn:aws:iam::111122223333:user/dana.contractor | This user does not have AdministratorAccess. | - |
| PASS | HIGH | IAM-08 | arn:aws:iam::111122223333:policy/BookingDataAccess | No broad escalation action was found. | - |
| PASS | HIGH | IAM-08 | arn:aws:iam::111122223333:policy/FinanceReportsRead | No broad escalation action was found. | - |
| PASS | HIGH | IAM-08 | arn:aws:iam::111122223333:role/vendor-monitoring \(inline metrics\) | No broad escalation action was found. | - |
| PASS | MEDIUM | IAM-05 | arn:aws:iam::111122223333:user/alice.ops \(password\) | This credential was last used 1 days ago. | - |
| PASS | MEDIUM | IAM-05 | arn:aws:iam::111122223333:user/ben.dev \(key 1\) | This credential was last used 3 days ago. | - |
| PASS | MEDIUM | IAM-05 | arn:aws:iam::111122223333:user/ben.dev \(password\) | This credential was last used 2 days ago. | - |
| PASS | MEDIUM | IAM-05 | arn:aws:iam::111122223333:user/chidi.finance \(password\) | This credential was last used 4 days ago. | - |
| PASS | MEDIUM | IAM-05 | arn:aws:iam::111122223333:user/ci-deploy \(key 1\) | This credential was last used 0 days ago. | - |
| PASS | MEDIUM | IAM-09 | arn:aws:iam::111122223333:role/booking-api | No other AWS account is trusted. | - |
| PASS | MEDIUM | IAM-09 | arn:aws:iam::111122223333:role/break-glass | No other AWS account is trusted. | - |
| PASS | MEDIUM | IAM-09 | arn:aws:iam::111122223333:role/github-deploy | No other AWS account is trusted. | - |
