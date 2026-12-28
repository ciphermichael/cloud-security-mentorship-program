# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Forensics

- **Core:** [RFC 3227: collecting and archiving evidence](https://www.rfc-editor.org/rfc/rfc3227.html). It is short and from 2002, and the order still helps.
- [NIST SP 800-86: forensic techniques in incident response](https://csrc.nist.gov/pubs/sp/800/86/final)
- **Core:** [AWS CloudTrail: validating log files](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
- [AWS CloudTrail: structure of a digest file](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-digest-file-structure.html)

## Threat intelligence

- **Core:** [Traffic Light Protocol 2.0](https://www.first.org/tlp/)
- [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html). Read only the part about indicators.
- [MITRE ATT&CK](https://attack.mitre.org/)

## Workload protection

- **Core:** [Falco: basic elements of rules](https://falco.org/docs/concepts/rules/basic-elements/)
- [Falco: the public rules](https://github.com/falcosecurity/rules)
- [Amazon GuardDuty: Runtime Monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring.html)

## Going further

- Choose a public incident report of a company. Mark what was seen, what was concluded and what is missing.
- Read [`digests.py`](../../labs/week-20-forensics/digests.py). What could an attacker with the rights of the log archive team still do? What does the signature of CloudTrail add?
