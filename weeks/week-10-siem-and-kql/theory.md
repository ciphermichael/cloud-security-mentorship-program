# Theory: SIEM and KQL

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. What a SIEM is for

SIEM means security information and event management. It collects logs from many systems, keeps them, searches them on a schedule and turns results into alerts.

```mermaid
flowchart LR
    A[AWS CloudTrail] --> I[Collect and<br>give columns]
    B[Entra ID sign-ins] --> I
    C[Microsoft 365] --> I
    I --> S[(Workspace)]
    S --> R[Rules on a schedule]
    R --> N[Incidents]
    S --> H[Queries by people]
    I -.-> X[(Cheap storage)]
```

Reading the diagram:

- **Trust boundary:** the workspace. It holds the evidence for the whole company, so few people may change or delete there, and it should not depend on the systems it watches.
- **Dependency:** rules see only what has arrived. If a connector stops, its rules go quiet without an error.
- **Controls:** choose what is searched all the time, and what goes to cheap storage until you need it.

### Which product

This course uses **Microsoft Sentinel** and its query language, KQL. Azure Monitor and Microsoft Defender use KQL too. Splunk, Google SecOps and Amazon OpenSearch use other languages, but the ideas are the same: filter, count, group, join.

Sentinel is moving to the Defender portal. [After 31 March 2027](https://learn.microsoft.com/en-us/azure/sentinel/overview) the Azure portal no longer supports it, so ignore older guides that send you there. Microsoft also now recommends [custom detections](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay) in that portal for new rules. The queries and the thinking in this week apply to both kinds of rule.

### What to send

Sentinel charges for the amount of data. Sending everything is expensive and hides what matters. For each source ask:

1. Which rule or investigation would use it?
2. How much is it each day?
3. Do we need to search it every few minutes, or only after an incident?

Sign-ins and changes are small and valuable. Network flows are large, and often fit better in cheap storage.

## 2. KQL

A query begins with a table. Each line after a pipe takes the rows from the line above, and passes its own result on:

```kusto
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == "50126"
| summarize Failures = count(), Users = dcount(UserPrincipalName) by IPAddress
| sort by Failures
```

Read it aloud: take the sign-ins, keep the last hour, keep wrong passwords, count them and the different users for each address, and show the largest first.

| Operator | Use |
| --- | --- |
| `where` | Keep rows that match |
| `extend` | Add a column |
| `project` | Choose columns |
| `summarize ... by` | Group and count |
| `join kind=inner` | Combine rows from two results that share a value |
| `let` | Give a value or a result a name |

### Details that cause errors

- **Filter by time first.** It is faster, and it states what you looked at.
- **`ResultType` is text.** Write `"0"`, not `0`. Zero means success.
- **`has` finds whole words** and is fast. `contains` finds any part and is slower.
- **`==` compares exactly.** `=~` ignores capital letters.
- **Missing values:** use `isempty()` for text and `isnull()` for other types. A comparison such as `>` with a missing number is never true, so the row disappears in silence.
- **Always write the kind of a join.** The default, `innerunique`, [removes duplicate rows](https://learn.microsoft.com/en-us/kusto/query/join-operator) from the left side first.
- **Nested data:** the AWS table stores `RequestParameters` as text. Use `parse_json()`, then a dot to reach a field.

### Sign-in results that matter

| `ResultType` | [Meaning](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) |
| --- | --- |
| `0` | Success |
| `50126` | Wrong user name or password |
| `50074` | The password was right, and MFA is still needed |
| `500121` | The MFA step failed or was refused |
| `50053` | Locked, or blocked because of a bad address |

Look at `50074` again. From an attacker's address, it is bad news: **the password is known**, and only MFA stands in the way.

## 3. From query to rule

A scheduled rule is a query with settings:

| Setting | Question |
| --- | --- |
| Query | What does the attack look like in the data? |
| Interval | How often do we look? |
| Lookback | How far back does each run see? |
| Threshold | How much is too much? |
| Entity | Who or what is it about: a user, an address, a computer? |
| Severity and technique | How bad is it, and what is the attacker doing? |

In Sentinel, interval and lookback may be [from 5 minutes to 14 days](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview). A rule that needs a year of history has to be built in another way.

### Logs arrive late

An event has two times: when it happened (`TimeGenerated`), and when it arrived (`ingestion_time()`).

```mermaid
sequenceDiagram
    participant E as Event
    participant W as Workspace
    participant R as Rule, every 5 min, looks back 5 min
    E->>E: 15:20 happens
    R->>W: 15:25 look at 15:20 to 15:25
    W-->>R: nothing
    E->>W: 15:47 arrives
    R->>W: 15:50 look at 15:45 to 15:50
    W-->>R: nothing, the event is too old
```

The rule never sees the event, and nobody gets an error. [Microsoft's advice](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay) is to look further back, and to use only events that arrived since the last run, so that you are not told twice:

```kusto
AWSCloudTrail
| where ingestion_time() > ago(5m)
```

Set the interval to 5 minutes and the lookback to an hour. This works when a rule looks at single events. A rule that counts needs the whole period, so it uses a longer lookback without this filter, and accepts repeated alerts. Sentinel can group those into one incident.

### ATT&CK mapping

[MITRE ATT&CK](https://attack.mitre.org/) gives names to what attackers do. A technique ID on each rule shows which behaviour you look for and where you have nothing. Two warnings:

- One rule for a technique does not mean that you are covered. It finds one way of doing it.
- IDs change. In 2026 the tactic "Defense Evasion" was divided into "Stealth" and "Defense Impairment", and T1562.008 became T1685.002. Note the version that you used. The current one is v20.

## 4. Measuring and tuning

| | Attack | Normal |
| --- | --- | --- |
| **Alert** | Caught | False alarm |
| **No alert** | Missed | Correctly quiet |

Two questions describe a rule:

- **Of the attacks, how many did we catch?** This is called recall.
- **Of the alerts, how many were attacks?** This is called precision.

A lower threshold catches more and disturbs more. There is no perfect number, so decide with evidence:

1. Run the rule on at least two weeks of real logs.
2. Look at every alert. What normal work caused it?
3. Prefer a **better question** to a higher number. "Many failures" also describes a broken telephone. "Many different users from one address" does not.
4. Use narrow exceptions, with a reason and a review date.
5. Test again with a simulated attack, because tuning can make a rule blind.

Attackers adapt. A slow password spray with one attempt an hour passes under most thresholds. Write down what your rule cannot see.

**Be honest about small samples.** "No false alarms" on one day of test data is not a promise about next month.

## Key points

- Send logs for a reason, and notice when a source goes quiet.
- Learn the difference between a wrong password, a right password without MFA, and success.
- A silent rule may be broken. Late logs are a common cause.
- Improve the question before you raise the threshold.
- Report both numbers: attacks missed and false alarms.
