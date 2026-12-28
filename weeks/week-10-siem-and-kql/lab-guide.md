# Lab guide: from query to tested rule

<!-- lab: labs/week-10-siem -->

It is the evening of Monday 7 December. Harbourline's sign-in and AWS logs now arrive in one workspace. Something happened today. First you investigate it by hand, and then you write rules that would find it next time.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Investigate with KQL | None | Free |
| 2 | Repair three rules | None | Free |
| 3 | Measure and tune | None | Free |
| 4 | Optional: use the real thing | Microsoft account | Free |

All data is synthetic. The commands and outputs in parts 1 to 3 are tested automatically on Ubuntu.

**About the tool.** Parts 1 to 3 use a small KQL runner that belongs to this course. It supports a [part of the language](../../shared/python/README.md#the-kql-runner), and refuses the rest with an error. Column names are those of the real tables, and Microsoft's own parser accepts every query here. Performance, costs and connectors are not simulated.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-10-siem
```

Make a folder for your own queries:

<!-- run -->

```bash
mkdir -p queries
```

`data/` holds one file for each table. `ago()` needs a fixed time, because the data does not move. You set it with `--now`.

## Part 1: investigate

**1. What is in the table?** Save this as `queries/results.kql`:

<!-- file: queries/results.kql -->

```kusto
SigninLogs
| summarize Events = count() by ResultType
| sort by Events
```

<!-- run -->

```bash
python -m academy_common.kql queries/results.kql --now 2026-12-08T00:00:00Z
```

<!-- output -->

```text
ResultType  Events
----------  ------
50126       106
0           82
50074       24
500121      21
4 row(s)
```

Look up the four codes in the [theory](theory.md#sign-in-results-that-matter).

**2. Who fails?** Save as `queries/failures.kql`:

<!-- file: queries/failures.kql -->

```kusto
SigninLogs
| where ResultType == "50126"
| summarize Failures = count(), Users = dcount(UserPrincipalName) by IPAddress
| sort by Failures
```

<!-- run -->

```bash
python -m academy_common.kql queries/failures.kql --now 2026-12-08T00:00:00Z
```

<!-- output -->

```text
IPAddress       Failures  Users
--------------  --------  -----
198.51.100.200  48        1
203.0.113.20    41        8
192.0.2.77      17        17
3 row(s)
```

Which line is the attack? The one with the **fewest** failures: 17 users, one attempt each. This is a password spray.

**3. Now you.** Write a query for each question, and save it in `queries/`:

1. What did the addresses that begin with `192.0.2.` do, and when? Show the first and last time and all results for each address.
2. Whose password does the attacker know?
3. Did the attacker get in anywhere?

<details>
<summary>Queries and answers</summary>

<!-- file: queries/attacker.kql -->

```kusto
SigninLogs
| where IPAddress startswith "192.0.2." and ResultType != "50126"
| summarize Attempts = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
    by UserPrincipalName, IPAddress, ResultType
| sort by First asc
```

<!-- run -->

```bash
python -m academy_common.kql queries/attacker.kql --now 2026-12-08T00:00:00Z
```

<!-- output -->

```text
UserPrincipalName          IPAddress   ResultType  Attempts  First                Last
-------------------------  ----------  ----------  --------  -------------------  -------------------
carol@harbourline.example  192.0.2.77  50074       1         2026-12-07 10:53:00  2026-12-07 10:53:00
erin@harbourline.example   192.0.2.78  500121      9         2026-12-07 14:00:00  2026-12-07 14:07:20
erin@harbourline.example   192.0.2.78  0           1         2026-12-07 14:10:00  2026-12-07 14:10:00
3 row(s)
```

Carol's password is known: the result was "MFA needed", not "wrong password". Erin's is known too. Erin refused nine prompts in eight minutes, and the tenth attempt worked. The attacker is in Erin's account. In a real company you would telephone now, not finish the lab.

</details>

**4. Look at AWS.** Which user made an access key for someone else? Which column tells you who **asked**, and where is the name of the person who **received** it?

## Part 2: three rules

`rules/` has three rules, each with a query and settings. `test_rules.py` runs them through the whole day on a schedule, and compares the alerts with what really happened.

**1. Test them.**

<!-- run -->

```bash
python test_rules.py .
```

<!-- output -->

```text
FAIL password-spray: caught 1 of 1, 2 false alarm(s), 431 alert(s)
       caught 192.0.2.77 after 33 min
       false alarm 198.51.100.200: one broken job with one account
       false alarm 203.0.113.20: the whole office shares this address, and one telephone has an old password
FAIL mfa-fatigue: caught 1 of 1, 2 false alarm(s), 19 alert(s)
       caught erin@harbourline.example after 5 min
       false alarm grace@harbourline.example: a broken app on her telephone. Nobody got in.
       false alarm frank@harbourline.example: a new telephone. Nobody got in.
FAIL key-for-another-user: caught 0 of 1, 0 false alarm(s), 0 alert(s)
       MISSED ben: ben made a key for backup-svc, and the event arrived 27 minutes late
0 of 3 rules are ready.
```

Which rule is the most dangerous? The last one. It makes no noise, so it looks healthy.

**2. Repair them.** Change the `.kql` file, the `.json` file or both. Test one rule at a time with `--rule password-spray`.

Hints:

- `password-spray`: what separates one broken telephone from an attack on everyone? Which failures count?
- `mfa-fatigue`: find users with at least five refusals, then `join` them with later successes.
- `key-for-another-user`: first find out why it sees nothing. Then compare the two names. A key for yourself has an empty name, or your own.

<details>
<summary>One way to do it</summary>

<!-- file: rules/password-spray.kql -->

```kusto
// One address tries passwords for many different users.
SigninLogs
| where ResultType == "50126"
| summarize Users = dcount(UserPrincipalName), Attempts = count() by IPAddress
| where Users >= 10
```

<!-- file: rules/mfa-fatigue.kql -->

```kusto
// A user refuses many MFA prompts, and then one succeeds.
let Denied = SigninLogs
    | where ResultType == "500121"
    | summarize Denials = count(), LastDenial = max(TimeGenerated) by UserPrincipalName
    | where Denials >= 5;
SigninLogs
| where ResultType == "0"
| join kind=inner (Denied) on UserPrincipalName
| where TimeGenerated > LastDenial
| project TimeGenerated, UserPrincipalName, IPAddress, Denials
```

<!-- file: rules/key-for-another-user.kql -->

```kusto
// Events that arrived since the last run, wherever they are in the last hour.
AWSCloudTrail
| where EventName == "CreateAccessKey"
| where ingestion_time() > ago(5m)
| extend Target = tostring(parse_json(RequestParameters).userName)
| where isnotempty(Target) and Target != UserIdentityUserName
| project TimeGenerated, UserIdentityUserName, Target, SourceIpAddress
```

The last rule also needs a longer lookback. Set `"lookback": "1h"` in `rules/key-for-another-user.json`:

<!-- run -->

```bash
sed 's/"lookback": "5m"/"lookback": "1h"/' rules/key-for-another-user.json > new.json
mv new.json rules/key-for-another-user.json
grep -E 'every|lookback' rules/key-for-another-user.json
```

<!-- output -->

```text
  "every": "5m",
  "lookback": "1h",
```

</details>

<!-- run -->

```bash
python test_rules.py .
```

<!-- output -->

```text
ok   password-spray: caught 1 of 1, 0 false alarm(s), 70 alert(s)
       caught 192.0.2.77 after 33 min
ok   mfa-fatigue: caught 1 of 1, 0 false alarm(s), 4 alert(s)
       caught erin@harbourline.example after 15 min
ok   key-for-another-user: caught 1 of 1, 0 false alarm(s), 1 alert(s)
       caught ben after 30 min
3 of 3 rules are ready.
```

**3. Think about what you gave up.** The new `mfa-fatigue` rule is quiet about Grace, and it warns about Erin ten minutes later than the old one. Is that right? What would you do with nine refused prompts and no success?

## Part 3: measure and tune

**1. Try different thresholds.** For `password-spray`, change `Users >= 10` to each value below and run the test. Fill in the table in your notes:

| Threshold | Attack caught? | After how long | False alarms | Alerts |
| --- | --- | --- | --- | --- |
| 3 | | | | |
| 5 | | | | |
| 10 | | | | |
| 18 | | | | |

**2. Reduce repeated alerts.** The rule caught one attack and sent 70 alerts. Change only the settings in `password-spray.json`. How few can you get, and what does it cost?

**3. Think like the attacker.** How would you spray Harbourline's passwords without setting off your rule? Write a second rule, or explain which other control would stop you.

<details>
<summary>What to notice</summary>

- A low threshold is faster, but the office address begins to appear, because several people there make mistakes on the same day.
- At 18 the attack is missed, because it tried 17 users. A threshold is a promise to ignore everything below it.
- A lookback of 1 hour gives far fewer alerts than 6 hours. With 1 hour, a slow spray is never seen.
- An attacker can use many addresses, or one attempt an hour. MFA that resists phishing and blocking of common passwords help more than a cleverer rule.
- This is one day of data that was made for teaching. Your numbers say nothing about a real company.

</details>

**4. Add the technique.** Open each `.json` file and look up its ID on [attack.mitre.org](https://attack.mitre.org/). Is it right? Which tactic does it belong to?

## Part 4, optional: use the real thing

This part has not been tested. Microsoft offers a [Log Analytics demo environment](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-tutorial) with sample data. You need a Microsoft account, but no Azure subscription, and it costs nothing. Do not enter private data, because it is a shared environment.

1. Open the demo from the tutorial page.
2. List the tables. Run `SigninLogs | take 10` if that table is there. If not, use another.
3. Change your first query so that it works there. What did the real service accept that our tool refused?

Do **not** turn on Sentinel in your own subscription for this course. The [free trial](https://learn.microsoft.com/en-us/azure/sentinel/billing) has limits, and charges continue after it.

## Evidence to keep

- Your queries, and your answers about Carol, Erin and the access key
- Your three rules, and the output of `test_rules.py` before and after
- Your threshold table, with one sentence on the value you chose
- Your notes on how to get past your own rule

## Further challenges

- Write a rule that alerts when a **log source** has sent nothing for two hours. Why is it one of the most useful rules you can have?
- Join the sign-ins with the AWS events. Did `192.0.2.79` appear anywhere else?
- Add the attack that your rule misses to a copy of the data, and test again.
