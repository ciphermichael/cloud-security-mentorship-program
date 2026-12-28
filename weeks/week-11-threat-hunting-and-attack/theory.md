# Theory: threat hunting and ATT&CK

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. What hunting is

| | Detection | Hunting |
| --- | --- | --- |
| Starts with | A rule | A question |
| Runs | All the time | For a limited time, by a person |
| Result | An alert | Knowledge: an incident, a new rule, or a known gap |

```mermaid
flowchart LR
    T[Threat<br>report, incident, idea] --> Q[Question]
    Q --> D{Could our logs<br>show it?}
    D -->|no| G[Gap: report it]
    D -->|yes| H[Query and look]
    H --> F[Found:<br>start an incident]
    H --> N[Nothing found,<br>in this period and data]
    F --> R[New rule]
    N --> R
```

Reading the diagram:

- **Decision:** the check of the logs comes **before** the query. This is the step that people skip.
- **Outputs:** every path gives something useful. A gap is a result.
- **Failure:** without the check, "we have no logs" and "nothing happened" look exactly the same: zero rows.

A hunt is not a random search through logs, and it is not testing systems. You read records that your own organisation is allowed to read.

### Where questions come from

- A report about attacks on companies like yours
- An incident: what else would this attacker have done?
- A change: we connected a new system. How could it be misused?
- A gap: no rule covers this technique

### A good question

"Are we hacked?" cannot be answered. Make it smaller until a log could answer it:

> Between 1 and 14 December, did anyone outside the office give an application a new secret?

It has a **behaviour**, a **period**, and a **source** that would show it. Search for behaviour, not only for addresses from a report. Attackers change addresses in minutes. Changing how they work costs them much more.

## 2. The three honest results

| Result | Meaning | Say |
| --- | --- | --- |
| Found | There is evidence | What, when, who, and what we do not know yet |
| Nothing found | The logs were complete, and the query returned nothing | "In this period and in this data, this query found nothing" |
| Not assessed | The logs were missing for some or all of the time | "We cannot say. This is what we would need." |

**Never write "no evidence of compromise" without saying where you looked.** Readers hear "we are safe".

### Check the coverage

For every source, ask:

1. Does the table have events on every day of the period?
2. Is the **kind** of event there? CloudTrail can be complete, and still have no record of who read a file.
3. Is the amount normal? A table that shrinks by half is also a warning.
4. When does it begin? You cannot hunt before that day.

The tool in the lab counts days with no events. That is a simple check. In real work compare each hour with the same hour in other weeks.

A gap can itself be evidence. Ask who made it.

## 3. How to hunt

### Four ways to look

| Way | Example |
| --- | --- |
| **Search** for a behaviour | `StopLogging` was called |
| **Count** and look at the ends | Which identity made the most different calls? |
| **First seen** | Which application signed in from an address that it never used before? |
| **Follow** a clue | What else did this address do? |

Rare is not the same as bad. A new employee and an attacker both do things for the first time.

### Follow the clue

Attacks cross systems, so change the key as you go:

1. An **address** in the sign-in logs leads to a **user**.
2. The user in the audit log leads to an **application** they changed.
3. The application leads to a new **address**.
4. That address may lead to another user.

Note each step while you work. Later nobody will remember why you looked there.

### What attackers do after they get in

| Aim | In the cloud |
| --- | --- |
| Come back later | A new MFA method, a secret for an application, a new access key |
| Look around | Many `List` and `Describe` calls, and many refusals |
| Get more rights | A new role or policy |
| Hide | Stop a trail, or use a region that nobody watches |
| Take data | Read files, or share a snapshot with another account |

Two of these deserve attention, because changing the user's password does **not** stop them:

- **Consent to an application.** A user is asked to allow an app to read their mail. If they agree, [the attacker needs no password](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/protect-against-consent-phishing). The app keeps its access until somebody removes it.
- **A shared snapshot.** AWS lets you [share a snapshot](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html) with any account. The copy then happens in the attacker's account, where you have no logs.

## 4. ATT&CK and the report

[MITRE ATT&CK](https://attack.mitre.org/) describes real behaviour of attackers. **Tactics** are the aims, such as Persistence. **Techniques** are the ways, such as T1098.001, additional cloud credentials.

Use it to:

- give the same thing the same name
- ask what could come next
- see which behaviour you have never looked for

Rules for honest mapping:

1. **Map what you saw,** not what you suspect. Mark a suspicion as one.
2. **Use the most exact technique** that the evidence supports.
3. **Write the version.** This course uses v20.2. IDs are withdrawn: T1562.008, "disable cloud logs", is now [T1685.002](https://attack.mitre.org/techniques/T1685/002/).
4. **A coloured square is not protection.** A chart full of green shows where a rule exists, not that it works.

### The report

One page is enough:

- **Answer first:** what you found, and what must happen now
- **Question, period and sources,** with the gaps
- **Evidence:** a timeline with times in UTC, and the query that anyone can run again
- **Unknown:** what we do not know, and what would answer it
- **Next:** a new rule, a log to turn on, another hunt

### When a hunt becomes an incident

Stop hunting as soon as you have reason to believe that an attacker is active. Tell the person who leads incidents, and keep your notes and queries. Do not disable accounts or delete anything on your own. You could warn the attacker, or destroy evidence. Week 12 begins here.

## Key points

- First ask whether the logs could show it. Then write the query.
- Zero rows can mean "nothing happened" or "we were blind". Say which.
- Follow clues from address to user to application, and write down the path.
- Map only what you saw, with the ATT&CK version.
- Each hunt should leave something behind: a rule, a log source or a repaired gap.
