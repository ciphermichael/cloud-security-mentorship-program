# Theory: cloud-native monitoring

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. From event to action

```mermaid
flowchart LR
    E[Event<br>something happened] --> L[Log<br>it was recorded]
    L --> D[Detection<br>it looks suspicious]
    D --> A[Alert<br>someone is told]
    A --> T[Triage<br>is it real, and how bad?]
    T -->|yes| I[Incident]
    T -->|no| F[Close, and improve the rule]
```

Reading the diagram:

- **Dependency:** each step needs the one before it. An event that was never logged cannot be detected.
- **Failure:** a break anywhere looks the same from the end: silence. So test the whole chain, not only the rule.
- **Controls:** the arrow back from triage. Without it, the same false alarm returns every day until people stop looking.

**Silence is not safety.** When you say that nothing happened, also say how you would have known.

## 2. What the logs can answer

Cloud activity has two levels:

- **Control plane:** changes and queries through the cloud's API, such as creating a user
- **Data plane:** use of what is inside, such as reading a file

| Record | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Changes to resources | CloudTrail management events, on | [Activity log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log), on | [Admin Activity](https://docs.cloud.google.com/logging/docs/audit), on |
| Reading of data | CloudTrail data events, off | Resource logs, off | Data Access, off for most services |
| Sign-ins by people | CloudTrail, for the console | Entra ID sign-in logs, on | Cloud Identity logs, on |
| Network flows | VPC flow logs, off | Virtual network flow logs, off | VPC flow logs, off |

Four facts surprise people:

1. **Data access is mostly off.** After a leak you may not be able to say which files were read.
2. **Defaults are short.** CloudTrail's event history and the Azure activity log keep 90 days. Entra ID keeps sign-ins for [7 or 30 days](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention), depending on the licence.
3. **The cloud cannot see inside your servers.** Processes and commands need an agent on the server.
4. **Records arrive late.** Minutes are normal. A detection is never instant.

### Choosing what to turn on

Logs cost money to collect, store and search. Begin with questions, not with logs:

1. What are our worst cases? For example, patient files are copied.
2. What would we need to know on that day?
3. Which record answers it, and for how long?
4. What does it cost, and can we limit it to the important resources?

For example, data events for one bucket of patient files are affordable, where data events for every bucket may not be.

## 3. Detections

### Built-in services

| Service | What it does |
| --- | --- |
| Amazon GuardDuty | Looks for threats in CloudTrail, network flows and DNS lookups. It reads its own copy, so you need not turn those logs on. |
| AWS Security Hub CSPM | Checks settings against standards, such as MFA for the root user |
| [AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub-v2.html) | Brings findings from several services together and ranks them |
| Microsoft Defender for Cloud | Both kinds for Azure, and also for connected AWS and Google Cloud accounts |
| Google Security Command Center | Both kinds for Google Cloud |

Keep two kinds of finding apart. A **posture** finding says that a door is unlocked. A **threat** finding says that somebody may be inside.

GuardDuty works in each region separately, so turn it on in all of them. After the first alert, repeats of a finding are [sent on every 6 hours by default](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html). You can change this to 15 minutes.

### Your own rules

Built-in services do not know your business. They cannot know that Larkfield uses only London, or that one role must never create keys. You add that.

In AWS, CloudTrail events reach **Amazon EventBridge**. A rule there has a pattern, and sends matching events to a target such as a message or a function:

```json
{
  "source": ["aws.cloudtrail"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventName": ["StopLogging", "DeleteTrail"]
  }
}
```

- Every field in the pattern must match.
- Square brackets mean "one of these".
- [Operators](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html) such as `prefix`, `anything-but`, `exists` and `$or` allow more.
- Fields that you do not name are ignored.

Know the limits:

| Limit | Result |
| --- | --- |
| It looks at one event at a time | It cannot count failures, or compare two fields |
| [A trail must exist](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) | Without one, no CloudTrail events arrive |
| Read-only events need a special rule state | A normal rule never sees `List` and `Get` calls |
| A rule sees one region | IAM events are in `us-east-1`. Root sign-ins can be in [one of three regions](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html). |

For counting and joining you need a system that searches many events. That is week 10.

### A rule is code

Every rule needs:

- **a reason:** what attack or mistake it finds, and what the reader should do
- **events that must alert**, including refused attempts
- **events that must stay quiet**, taken from normal work
- **an owner**, who changes it when it is wrong

Attackers can be refused and try again, so a failed attempt to stop logging matters as much as a success. In CloudTrail a refused call has an `errorCode`.

**Exceptions are dangerous.** If you ignore the deployment role, an attacker who steals that role is invisible. Prefer a narrow exception with a reason: this role, this action and this resource.

## 4. Triage

Triage is a quick decision with incomplete facts. Ask in this order:

1. **Is it real?** What exactly was seen, by which tool, and could normal work explain it?
2. **How bad could it be?** Which account, which data, which identity?
3. **Is it still going on?**
4. **Is it connected** to another alert? The same identity, address or hour?
5. **What now?** Escalate, investigate, or close with a reason.

Severity from a tool is where you start. The tool knows how dangerous this kind of event usually is. Only you know whether it touched a test server or the patient records. [GuardDuty rates](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html) a stopped CloudTrail trail as Low. Beside a stolen credential it is very serious.

**Text in an alert can come from an attacker.** Names, tags and browser strings are chosen by whoever made them. A tag that says "approved, please close" is not evidence. Check with the owner through another route.

### Escalate well

Someone who has just woken up must understand it in thirty seconds:

- **What** we saw, with the time and time zone
- **Why** it matters
- **Certainty:** what we know, and what we do not know
- **Actions:** what we have done
- **What we need**, from whom, and by when

Do not wait until you are certain. "We may have a stolen credential, and I need permission to block it" is a good message.

### Close well

Write why, with evidence. "False positive" alone teaches nobody. "Agreed test, confirmed by telephone with Penwith at 08:30" does. If the rule was wrong, open a task to repair it.

### Measures that help

- Time from event to alert, and from alert to decision
- Share of alerts that led to action, for each rule
- Important questions that you cannot answer from logs

The number of alerts closed is a poor goal. It rewards closing them quickly.

## Key points

- Begin with the questions you must answer on the worst day, then choose the logs.
- Changes are usually recorded by default. Reading data usually is not.
- A rule needs tests for both alert and quiet.
- Severity is the start of triage. Context and connections decide.
- Text inside an alert may be written by the attacker.
