# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## KQL

- **Core:** [Best practices for queries](https://learn.microsoft.com/en-us/kusto/query/best-practices)
- [The join operator](https://learn.microsoft.com/en-us/kusto/query/join-operator)
- [Null values](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values)
- [Log Analytics tutorial, with a free demo environment](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-tutorial)

## Microsoft Sentinel

- **Core:** [Scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)
- **Core:** [Ingestion delay in rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [Custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Costs and billing](https://learn.microsoft.com/en-us/azure/sentinel/billing)
- [Connecting AWS](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws)

## Tables

- [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity) and [AWSCloudTrail](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awscloudtrail)
- [Entra ID sign-in error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)

## Attack techniques

- [ATT&CK versions](https://attack.mitre.org/resources/versions/)
- [T1110.003: password spraying](https://attack.mitre.org/techniques/T1110/003/)
- [T1621: MFA request generation](https://attack.mitre.org/techniques/T1621/)
- [T1098.001: additional cloud credentials](https://attack.mitre.org/techniques/T1098/001/)
- [T1114.003: email forwarding rule](https://attack.mitre.org/techniques/T1114/003/)

## Going further

- Read [`kql.py`](../../shared/python/src/academy_common/kql.py), the query runner. How does it make sure that a mistake is an error and not an empty result?
