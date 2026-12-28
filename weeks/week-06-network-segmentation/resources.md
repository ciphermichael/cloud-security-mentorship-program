# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## AWS

- **Core:** [Security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)
- **Core:** [Gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)
- [Compare security groups and network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/infrastructure-security.html)
- [Control access with endpoint policies](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html)
- [AWS PrivateLink pricing](https://aws.amazon.com/privatelink/pricing/)
- [Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html)

## Azure and Google Cloud

- **Core:** [Azure network security groups](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)
- **Core:** [Google Cloud VPC firewall rules](https://docs.cloud.google.com/firewall/docs/firewalls)
- [Azure Private Link](https://learn.microsoft.com/en-us/azure/private-link/private-link-overview)
- [Google Cloud Private Service Connect](https://docs.cloud.google.com/vpc/docs/private-service-connect)

## Web application firewall

- **Core:** [AWS WAF log fields](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html)
- [Testing and tuning AWS WAF protections](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing.html)
- [OWASP: SQL injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Terraform tests

- [Test mocking](https://developer.hashicorp.com/terraform/language/tests/mocking)

## Attack techniques

- [MITRE ATT&CK T1190: exploit public-facing application](https://attack.mitre.org/techniques/T1190/)
- [MITRE ATT&CK T1021: remote services](https://attack.mitre.org/techniques/T1021/), a common way to move between systems

## Going further

- Read [`reach.py`](../../labs/week-06-segmentation/reach.py) and list three real situations in which it would give the wrong answer.
