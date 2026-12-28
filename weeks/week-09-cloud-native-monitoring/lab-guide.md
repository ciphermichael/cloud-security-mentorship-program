# Lab guide: see it, detect it, decide

<!-- lab: labs/week-09-monitoring -->

Harbourline's logs now arrive safely in their own account. Nobody reads them. Your task is to find out what they can answer, to write the first detections, and to handle a busy Monday morning.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Match questions to logs | None | Free |
| 2 | Write and test detection rules | None | Free |
| 3 | Triage seven alerts | None | Free |
| 4 | Optional: GuardDuty sample findings | AWS | Free during the trial |

All data is synthetic. The commands and outputs in parts 1 and 2 are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-09-monitoring
```

## Part 1: what can the logs answer?

`coverage.csv` holds twelve questions that people ask after an incident. For each one, fill in:

- `source`: the best record, using one of the names below
- `on_by_default`: `yes` or `no`

```text
cloudtrail-management  cloudtrail-data  flow-logs      dns-logs
waf-logs               host-agent       activity-log   resource-logs
sign-in-logs           admin-activity   data-access    database-audit
```

Check your answers:

<!-- run -->

```bash
python check_coverage.py coverage.csv | tail -n 1
```

At the start you see:

<!-- output -->

```text
0 of 12 are correct.
```

Repeat until all twelve are correct. Then answer in your notes: for Harbourline's customer database, which two gaps would you close first, and how would you limit the cost?

<details>
<summary>Answers, if you are stuck</summary>

On by default: C1 `cloudtrail-management`, C7 `activity-log`, C9 `sign-in-logs`, C10 `admin-activity`.

Not on by default: C2 `cloudtrail-data`, C3 `flow-logs`, C4 `dns-logs`, C5 `waf-logs`, C6 `host-agent`, C8 `resource-logs`, C11 `data-access`, C12 `database-audit`.

</details>

## Part 2: write detection rules

`rules/` has four EventBridge patterns that somebody wrote in a hurry. `tests.json` has 18 events, each with the correct decision.

**1. Run the tests.**

<!-- run -->

```bash
python match.py .
```

<!-- output -->

```text
ok   M1 logging-changed: alert
FAIL M2 logging-changed: quiet
       expected alert: a deleted trail is as bad as a stopped one
FAIL M3 logging-changed: quiet
       expected alert: selectors can hide events while the trail still runs
ok   M4 logging-changed: alert
ok   M5 logging-changed: quiet
ok   M6 root-used: alert
ok   M7 root-used: alert
FAIL M8 root-used: alert
       expected quiet: an AWS service acted for the account, not a person
ok   M9 root-used: quiet
ok   M10 open-to-the-internet: alert
ok   M11 open-to-the-internet: alert
ok   M12 open-to-the-internet: alert
FAIL M13 open-to-the-internet: alert
       expected quiet: only one address is allowed
ok   M14 open-to-the-internet: quiet
ok   M15 sign-in-without-mfa: alert
ok   M16 sign-in-without-mfa: quiet
FAIL M17 sign-in-without-mfa: alert
       expected quiet: the sign-in failed
FAIL M18 sign-in-without-mfa: alert
       expected quiet: staff who come through Entra ID use MFA there, and AWS cannot see it
12 of 18 decisions are correct.
```

There are two kinds of failure: missed attacks, and false alarms. Which kind does each rule have?

**2. Repair the rules**, one at a time. Look at the events in `tests.json` to find the field that separates the two cases. Run the tests after each change.

Hints:

- `logging-changed`: a list can hold several names.
- `root-used`: `{"exists": false}` matches when a field is absent.
- `open-to-the-internet`: IPv4 and IPv6 are in different fields. `$or` accepts a list of patterns.
- `sign-in-without-mfa`: what is different about the user, and about the result?

<details>
<summary>One way to do it</summary>

Save each as a file in `rules/`.

`logging-changed.json`:

<!-- file: rules/logging-changed.json -->

```json
{
  "source": ["aws.cloudtrail"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventName": ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
  }
}
```

`root-used.json`:

<!-- file: rules/root-used.json -->

```json
{
  "detail": {
    "userIdentity": {
      "type": ["Root"],
      "invokedBy": [{"exists": false}]
    }
  }
}
```

`open-to-the-internet.json`:

<!-- file: rules/open-to-the-internet.json -->

```json
{
  "source": ["aws.ec2"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventName": ["AuthorizeSecurityGroupIngress"],
    "requestParameters": {
      "ipPermissions": {
        "items": {
          "$or": [
            {"ipRanges": {"items": {"cidrIp": ["0.0.0.0/0"]}}},
            {"ipv6Ranges": {"items": {"cidrIpv6": ["::/0"]}}}
          ]
        }
      }
    }
  }
}
```

`sign-in-without-mfa.json`:

<!-- file: rules/sign-in-without-mfa.json -->

```json
{
  "source": ["aws.signin"],
  "detail-type": ["AWS Console Sign In via CloudTrail"],
  "detail": {
    "userIdentity": {"type": ["IAMUser"]},
    "responseElements": {"ConsoleLogin": ["Success"]},
    "additionalEventData": {"MFAUsed": ["No"]}
  }
}
```

</details>

<!-- run -->

```bash
python match.py . | tail -n 1
```

<!-- output -->

```text
18 of 18 decisions are correct.
```

**3. Attack your own rules.** Write the answers in your notes:

1. How could an attacker open SSH to almost the whole internet without setting off `open-to-the-internet`?
2. Web servers must be open on port 443. Will the rule disturb the team? What would you change?
3. You want an alert when a user creates a key **for a different user**. Why can this pattern language not do it?
4. In which regions must each rule exist?

<details>
<summary>Answers</summary>

1. Two rules with `0.0.0.0/1` and `128.0.0.0/1` cover everything. So does changing a rule with `ModifySecurityGroupRules`, which is another event. An event rule is fast but narrow, so add a posture check that looks at the result, such as AWS Config or project 01's approach.
2. Yes, if the team opens 443 often. Add a condition on the port. Remember that a rule for all ports has no port fields, or has -1, and must still raise an alert.
3. A pattern compares a field with a fixed value. It cannot compare two fields of the same event. Send all `CreateAccessKey` events to a function that compares them, or use a SIEM query.
4. `open-to-the-internet` in every region. IAM changes are recorded in `us-east-1`. Sign-ins can be in several regions. It is easier to have a rule in each region that forwards to one central place.

</details>

## Part 3: Monday morning

It is 10:00 on Monday 7 December. `data/alerts.json` holds seven alerts and some context.

**1. Triage them.** Create `triage.csv` with these columns: `id`, `order`, `decision`, `reason`, `next step`. The decision is `escalate`, `investigate` or `close`. Give yourself 30 minutes.

**2. Look for connections.** Do any alerts describe the same attack?

**3. Write one escalation message** of no more than 120 words, using the five points from the [theory](theory.md#escalate-well).

<details>
<summary>A worked answer. Finish yours first.</summary>

| Order | Alerts | Decision | Reason |
| --- | --- | --- | --- |
| 1 | A2 and A4 | Escalate now | One stolen identity, `booking-api`. It was used outside AWS at 08:40, and it stopped the production trail at 08:55. A4 is rated Low alone. Together they are the most serious thing here. CloudTrail management events may be missing from the archive since 08:55. Event history still has them. |
| 2 | A7 | Escalate | The address belongs to the test company, but the agreement covers only dev, and this is production. Telephone Penwith on a known number and ask them to stop. The tag proves nothing. |
| 3 | A5 | Investigate now | Ben is on holiday, so travel could explain it. So could a stolen password. Ask Ben by telephone, not by email. Look at the three files and his other sign-ins. |
| 4 | A1 and A6 | Close after a check | Inside the agreed test, in dev. Confirm the address and hours with Penwith, and record who confirmed. |
| 5 | A3 | Plan | Rated Critical, but it is a setting that has been open for 61 days. Fix it this week. Nobody is attacking now. |

A message:

> **08:40 to 08:55 UTC, production:** credentials of the server role `booking-api` were used from outside AWS (192.0.2.77), and the same role then stopped our audit trail. We believe that the credentials are stolen. We do **not** know what else was done, or whether customer data was read.
>
> We have started the trail again. We have changed nothing else.
>
> **I need Ana's approval by 10:20** to revoke the role's current sessions. The booking site may fail for about a minute while its servers get new credentials.

Whether you start the trail yourself depends on your rules. If you may not, ask for that first.

</details>

**4. Learn from it.** Which one change would have prevented the most serious alert, and which would have shown it earlier?

## Part 4, optional: GuardDuty in your own account

This part has not been tested against a live account.

**Cost.** GuardDuty has a [30-day trial](https://aws.amazon.com/guardduty/pricing/) for each new account and region. After that you pay for the events it reads. If GuardDuty is already on, do not do this part in that account, because step 5 deletes its findings.

**Permissions.** You need to manage GuardDuty. Use your own lab account from the [setup guide](../../docs/lab-environment-setup.md#a-safe-cloud-account), and one region.

1. Confirm the account, and that there is no detector yet. The second command should print an empty list:

   ```bash
   aws sts get-caller-identity
   aws guardduty list-detectors
   ```

2. Turn it on: `aws guardduty create-detector --enable`. Note the detector ID.
3. Ask for sample findings. They are clearly marked, and nothing is attacked:

   ```bash
   aws guardduty create-sample-findings --detector-id YOUR_DETECTOR_ID \
     --finding-types "Stealth:IAMUser/CloudTrailLoggingDisabled" "Recon:EC2/Portscan"
   ```

4. Open the GuardDuty console. For one finding, write down the resource, the actor, the action and the severity.
5. Turn it off. **This deletes the detector's settings and findings for ever:** `aws guardduty delete-detector --detector-id YOUR_DETECTOR_ID`
6. Prove it: `aws guardduty list-detectors` prints an empty list again.

## Evidence to keep

- Your completed `coverage.csv`, and your answer about the two gaps
- Your four rules, the output of `match.py`, and your answers on attacking them
- `triage.csv` and your escalation message, written before you read the worked answer
- One paragraph on where your order differed from the worked answer, and why

## Further challenges

- Add three events to `tests.json` that you expect to break one of your rules.
- Send an alert for `ConsoleLogin` failures. How many a day would a company of 200 people see? What does this say about single-event rules?
- Read how [AWS's own engine](https://github.com/aws/event-ruler) matches lists of objects. `match.py` was compared with it.
