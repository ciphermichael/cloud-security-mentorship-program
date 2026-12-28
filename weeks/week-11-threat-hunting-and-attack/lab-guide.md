# Lab guide: follow the attacker

<!-- lab: labs/week-11-hunting -->

It is 15 December. Last week's rules showed that someone entered Erin's account at Harbourline on 7 December, and that Ben's account made a key for `backup-svc`. Erin's password was changed the next morning, and everybody relaxed. Your lead asks, "What else did they do?"

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Read a finished hunt | None | Free |
| 2 | Complete five hunts | None | Free |
| 3 | Timeline, techniques and report | None | Free |

All data is synthetic. The commands and outputs in parts 1 and 2 are tested automatically on Ubuntu.

Some facts you need:

- The office address is `203.0.113.20`.
- Harbourline owns the AWS accounts `111122223333` (production) and `444455556666` (dev).
- Production logs should be complete. Reading of ticket files should be recorded.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-11-hunting
```

Make a folder for your own queries:

<!-- run -->

```bash
mkdir -p queries
```

Each hunt in `hunts/` has two files: a `.json` file with the question, the sources and the conclusion, and a `.kql` file with the query. The first hunt is finished. For the others the queries are missing.

## Part 1: read a finished hunt

**1. Run it.**

<!-- run -->

```bash
python hunt.py . --show H1
```

<!-- output -->

```text
ok   h1: found
       1 row(s) for: Did somebody outside the office give an application a new secret, so that they could come back?
       AuditLogs: 14 of 14 days
TimeGenerated        Who                       Address     Application
-------------------  ------------------------  ----------  ------------
2026-12-07 14:31:00  erin@harbourline.example  192.0.2.78  Booking sync
1 row(s)
FAIL h2: technique '' is not in attack.json
FAIL h3: T1562.008 is retired. Use T1685.002.
FAIL h4: technique '' is not in attack.json
FAIL h5: technique '' is not in attack.json
FAIL h6: technique '' is not in attack.json
1 of 6 hunts are complete.
```

This is serious. Erin's password was changed, but the attacker had given the application **Booking sync** a secret of their own. That secret still works.

**2. Read both files,** `hunts/h1.json` and `hunts/h1.kql`. Find the behaviour, the period and the source.

**3. Follow the clue.** Has Booking sync been used from a new address? Save this as `queries/booking-sync.kql`:

<!-- file: queries/booking-sync.kql -->

```kusto
AADServicePrincipalSignInLogs
| where ServicePrincipalName == "Booking sync" and ResultType == "0"
| summarize SignIns = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by IPAddress
```

<!-- run -->

```bash
python -m academy_common.kql queries/booking-sync.kql --now 2026-12-15T00:00:00Z
```

<!-- output -->

```text
IPAddress      SignIns  First                Last
-------------  -------  -------------------  -------------------
198.51.100.60  42       2026-12-01 02:09:00  2026-12-14 18:07:00
192.0.2.80     4        2026-12-08 03:27:00  2026-12-13 03:07:00
2 row(s)
```

What does the second line tell you about the night of 13 December?

## Part 2: complete five hunts

For each hunt from H2 to H6:

1. Decide which table could answer the question. Write it in `sources`. If only one kind of event can answer it, add a filter, as in this example:

   ```json
   "sources": [{"table": "AWSCloudTrail", "where": "EventName == \"GetObject\""}]
   ```

2. Choose the technique from `attack.json`.
3. Write the query in the `.kql` file. It should return only rows that you would report.
4. Write the result: `found`, `nothing_found` or `not_assessed`.
5. Explain it in `notes`, in your own words.

| Hunt | Question |
| --- | --- |
| H2 | Did an identity look around in AWS, with many different read calls in a short time? |
| H3 | Did anyone stop or change our audit trail? |
| H4 | Did anyone share a snapshot with an AWS account that is not ours? |
| H5 | Did any identity except `booking-api` read ticket files? |
| H6 | Did anyone give a new application access to company data? |

The tool compares your conclusion with the evidence. It does not accept `nothing_found` if a source has a gap.

Hints:

- H2: group by identity and hour, and count **different** event names. The events called `List`, `Describe` and `Get` read things.
- H4: `RequestParameters` is text. After `parse_json()`, look for `createVolumePermission.add.items[0].userId`.
- H5: write the filter in `sources` first, and look at the days.

<details>
<summary>One set of answers. Try each hunt for 30 minutes first.</summary>

H2:

<!-- file: hunts/h2.kql -->

```kusto
// Many different read calls by one identity in one hour.
AWSCloudTrail
| where EventName startswith "List" or EventName startswith "Describe" or EventName startswith "Get"
| summarize Calls = dcount(EventName), Refused = countif(ErrorCode != "")
    by UserIdentityArn, Hour = bin(TimeGenerated, 1h)
| where Calls >= 8
```

<!-- file: hunts/h2.json -->

```json
{
  "id": "H2",
  "question": "Did an identity look around in AWS, with many different read calls in a short time?",
  "technique": "T1580",
  "from": "2026-12-01",
  "to": "2026-12-14",
  "sources": [{"table": "AWSCloudTrail"}],
  "query": "h2.kql",
  "result": "found",
  "notes": "backup-svc made 11 different read calls in eight minutes, and five were refused."
}
```

H3:

<!-- file: hunts/h3.kql -->

```kusto
// Any change to a trail, and the moment when it started again.
AWSCloudTrail
| where EventName in ("StopLogging", "StartLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors")
| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress
| sort by TimeGenerated asc
```

<!-- file: hunts/h3.json -->

```json
{
  "id": "H3",
  "question": "Did anyone stop or change our audit trail?",
  "technique": "T1685.002",
  "from": "2026-12-01",
  "to": "2026-12-14",
  "sources": [{"table": "AWSCloudTrail"}],
  "query": "h3.kql",
  "result": "found",
  "notes": "backup-svc stopped the trail on 8 December at 22:55, and Ana started it 34 hours later."
}
```

H4:

<!-- file: hunts/h4.kql -->

```kusto
// Snapshots shared with accounts outside the company.
AWSCloudTrail
| where EventName == "ModifySnapshotAttribute"
| extend Request = parse_json(RequestParameters)
| extend SharedWith = tostring(Request.createVolumePermission.add.items[0].userId)
| where isnotempty(SharedWith) and SharedWith !in ("111122223333", "444455556666")
| project TimeGenerated, UserIdentityArn, Snapshot = tostring(Request.snapshotId), SharedWith
```

<!-- file: hunts/h4.json -->

```json
{
  "id": "H4",
  "question": "Did anyone share a snapshot with an AWS account that is not ours?",
  "technique": "T1537",
  "from": "2026-12-01",
  "to": "2026-12-14",
  "sources": [{"table": "AWSCloudTrail"}],
  "query": "h4.kql",
  "result": "found",
  "notes": "backup-svc shared a snapshot of the booking volume with the unknown account 999988887777."
}
```

H5:

<!-- file: hunts/h5.kql -->

```kusto
// Reads of ticket files by anything except the application.
AWSCloudTrail
| where EventName == "GetObject"
| where parse_json(RequestParameters).bucketName == "harbourline-tickets"
| where SessionIssuerUserName != "booking-api"
| summarize Files = count() by UserIdentityArn, SourceIpAddress
```

<!-- file: hunts/h5.json -->

```json
{
  "id": "H5",
  "question": "Did any identity except booking-api read ticket files?",
  "technique": "T1530",
  "from": "2026-12-01",
  "to": "2026-12-14",
  "sources": [{"table": "AWSCloudTrail", "where": "EventName == \"GetObject\""}],
  "query": "h5.kql",
  "result": "not_assessed",
  "notes": "Reads were not recorded before 10 December, and that includes the days of the attack."
}
```

H6:

<!-- file: hunts/h6.kql -->

```kusto
// Consent to applications, successful or not.
AuditLogs
| where OperationName == "Consent to application"
| project TimeGenerated, InitiatedBy, TargetResources, Result
```

<!-- file: hunts/h6.json -->

```json
{
  "id": "H6",
  "question": "Did anyone give a new application access to company data?",
  "technique": "T1528",
  "from": "2026-12-01",
  "to": "2026-12-14",
  "sources": [{"table": "AuditLogs"}],
  "query": "h6.kql",
  "result": "nothing_found",
  "notes": "The audit log is complete for these 14 days. Consents before 1 December are not covered."
}
```

</details>

<!-- run -->

```bash
python hunt.py .
```

<!-- output -->

```text
ok   h1: found
       1 row(s) for: Did somebody outside the office give an application a new secret, so that they could come back?
       AuditLogs: 14 of 14 days
ok   h2: found
       1 row(s) for: Did an identity look around in AWS, with many different read calls in a short time?
       AWSCloudTrail: 13 of 14 days, nothing on 09 Dec
ok   h3: found
       2 row(s) for: Did anyone stop or change our audit trail?
       AWSCloudTrail: 13 of 14 days, nothing on 09 Dec
ok   h4: found
       1 row(s) for: Did anyone share a snapshot with an AWS account that is not ours?
       AWSCloudTrail: 13 of 14 days, nothing on 09 Dec
ok   h5: not_assessed
       0 row(s) for: Did any identity except booking-api read ticket files?
       AWSCloudTrail (EventName == "GetObject"): 5 of 14 days, nothing on 01 Dec, 02 Dec, 03 Dec, 04 Dec, 05 Dec, 06 Dec, 07 Dec, 08 Dec, 09 Dec
ok   h6: nothing_found
       0 row(s) for: Did anyone give a new application access to company data?
       AuditLogs: 14 of 14 days
6 of 6 hunts are complete.
```

**Compare H5 and H6.** Both queries return zero rows. Why do they have different results? Answer in your notes.

**About the gap on 9 December:** the archive is empty, but AWS keeps management events for 90 days in the event history, even when a trail is stopped. Where would you look next, and before which date?

## Part 3: tell the story

**1. Timeline.** Make a table in UTC with these columns: time, what happened, identity, address, source, technique, certainty. Begin with the MFA prompts from week 10. Add what you find in `AuditLogs` between 14:10 and 14:31 on 7 December. Show the gap in the logs as a row of its own.

<details>
<summary>Check your timeline</summary>

| Time (UTC) | Event | Technique | Certainty |
| --- | --- | --- | --- |
| 7 Dec, 14:10 | Erin's account is entered from 192.0.2.78 | T1078.004 | Seen |
| 14:16 | A new MFA method is added to Erin's account | T1556.006 | Seen |
| 14:31 | A secret is added to Booking sync | T1098.001 | Seen |
| 15:20 | Ben's account makes a key for `backup-svc` from 192.0.2.79 | T1098.001 | Seen. How Ben's account was taken is unknown. |
| 15:31 to 15:38 | `backup-svc` makes 11 different read calls | T1580 | Seen |
| 8 Dec, about 03:00 | Booking sync signs in from 192.0.2.80 for the first time | T1550.001 | Seen. What it read is unknown. |
| 22:12 | A snapshot of the booking volume is shared with an unknown account | T1537 | Seen. Whether it was copied is unknown. |
| 22:55 | The trail is stopped | T1685.002 | Seen |
| 8 Dec, 22:55 to 10 Dec, 09:00 | **No events in the archive** | | Gap |
| 13 Dec, about 03:00 | Booking sync is used from 192.0.2.80 again | T1550.001 | Seen. **The attacker still has access.** |

</details>

**2. The new MFA method.** Erin's password was changed on 8 December. Why is that not enough?

**3. Report.** Write one page for your lead, using the list in the [theory](theory.md#the-report). The first sentence must say what is still open **now**.

**4. Leave something behind.** Choose one hunt and turn it into a scheduled rule, as in week 10. Which interval and lookback do you need?

## Evidence to keep

- Your six hunts, with queries and notes in your own words
- Your answer on H5 and H6
- Your timeline, with the gap and the certainty of each step
- Your one-page report

## Further challenges

- Draw your techniques in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Use one colour for "seen" and another for "could not check". Do not enter names or real data.
- `hunt.py` calls a day covered if it has one event. Show how an attacker could use this, and improve the check.
- Write the hunt that should follow: did Ben's account also receive MFA prompts, and from where?
