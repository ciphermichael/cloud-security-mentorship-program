# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Zero Trust

- **Core:** [NIST SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final), chapters 2 and 3
- [NIST SP 1800-35: implementing a Zero Trust architecture](https://csrc.nist.gov/pubs/sp/1800/35/final)
- [CISA: Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model)

## Access

- **Core:** [Entra: Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure)
- **Core:** [Entra: emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)
- [AWS: temporary elevated access](https://docs.aws.amazon.com/singlesignon/latest/userguide/temporary-elevated-access.html)
- [Google Cloud: Privileged Access Manager](https://docs.cloud.google.com/iam/docs/pam-overview)
- [NIST SP 800-63-4: digital identity](https://pages.nist.gov/800-63-4/)

## Identity attacks

- **Core:** [Entra ID Protection: risk detections](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks)
- [ATT&CK T1621: MFA request generation](https://attack.mitre.org/techniques/T1621/)
- [ATT&CK T1098.001: additional cloud credentials](https://attack.mitre.org/techniques/T1098/001/)
- [Entra: block device code flow](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)

## Going further

- Look at your own accounts. Which of them would survive a false sign-in page?
- Read [`check_access.py`](../../labs/week-18-zero-trust/check_access.py). Which missing value is not tested?
