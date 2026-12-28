# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Leading an incident

- **Core:** [NIST SP 800-61 Revision 3: incident response recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [AWS Security Incident Response documentation](https://docs.aws.amazon.com/security-ir/latest/userguide/)
- [CISA tabletop exercise packages](https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages)
- [ICO: personal data breaches, a guide](https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/)

## Evidence and containment

- **Core:** [Responding to a compromised EC2 instance](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-ec2.html)
- **Core:** [Security group connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)
- [Responding to compromised AWS credentials](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html)
- [Revoking the sessions of an IAM role](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)
- [Revoking a user's access in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [Creating EBS snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-creating-snapshot.html)

## Review

- [Blameless reviews, from Google's SRE book](https://sre.google/sre-book/postmortem-culture/)

## Going further

- Read [`check_playbook.py`](../../labs/week-12-incident-response/check_playbook.py). Which unsafe playbook would still pass all nine checks?
