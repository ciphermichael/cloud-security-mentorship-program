# Assignment: a morning at Larkfield

Allow about four hours. Finish the [lab](lab-guide.md) first.

## Scenario

It is Tuesday 15 December, 08:30 UTC. Your hunt at **Larkfield Clinics** gave a clear answer: the application **Clinic PDF Helper** still signs in every night, and the accounts `it.lead` and `finance` were used by the attacker. `finance` is now a Global Administrator. The director asks you to lead the incident. The clinics open at 09:00, and patients are waiting.

All people and data are invented.

## 1. The playbook

At 08:20 an access key of the AWS user `contractor` was used from `192.0.2.150`, the address that the attacker uses. The contractor's company says that nobody is working today.

Write `contain.py` for the request in `identity.json`, with the same two functions as in the lab:

```bash
cd labs/week-12-incident-response
python check_playbook.py identity contain.py
```

It must:

- record the user, with all keys and policies, before it changes anything
- block the user with a policy that denies everything, and set the active keys to `Inactive`
- delete nothing in `respond`
- follow all the rules in the [theory](theory.md#3-safe-automation)
- with `rollback`, activate only the keys that it disabled itself

The available calls are in `kit.py`. Do not edit `kit.py`, `check_playbook.py` or `identity.json`. Do not run your playbook against a real account.

## 2. The tabletop

Work through the injects in order, and do not read ahead. With a group, let one person read them aloud and allow ten minutes for each. Alone, set a timer and write before you read the next one.

For each inject, add lines to your decision log: time, what we know, decision, who decides, and the risk that we accept.

<details>
<summary>Inject 1, 08:30</summary>

The IT lead normally leads incidents. Their mailbox may be read by the attacker. Who has which role now, and how do you talk to each other?

</details>

<details>
<summary>Inject 2, 08:50</summary>

Your dry run for `contractor` is ready. The contractor's key also starts the job that publishes opening hours on the website. Who approves, and what do you tell them?

</details>

<details>
<summary>Inject 3, 09:10</summary>

Two clinics cannot open patient records. A colleague wanted to help and has disabled the key of `records-sync` "to be safe". Nobody has seen the attacker use it.

</details>

<details>
<summary>Inject 4, 09:40</summary>

The director wants everything finished in ten minutes: "Delete the application, delete the three accounts, reinstall the servers."

</details>

<details>
<summary>Inject 5, 10:15</summary>

`finance` has just signed in from `192.0.2.150`, and is adding a member to the group of administrators. Your plan to close all doors together needs another thirty minutes.

</details>

<details>
<summary>Inject 6, 11:00</summary>

The director asks, "Were patient files read? Do we have to report this?" Reads of patient files were recorded only from 9 December.

</details>

## 3. Incident record

Write three pages at most:

1. **Summary** for the director, in five sentences: what happened, what is contained, what is not, what we do not know, and what must be decided.
2. **Decision log** from the tabletop.
3. **Containment plan** for every door that you know of, with evidence, action, what stays open, and how to undo it.
4. **Review:** three findings without blame, each with an action, an owner, a date and a test.

Do not give a legal opinion. Say who must decide, and which facts they need from you.

## Submission

Add a folder named `week-12` to your portfolio repository, on a branch with a pull request:

```text
week-12/
├── contain.py
├── check-output.txt
├── dry-run.txt
└── incident-record.md
```

If you work alone, mark yourself with the [rubric](assessment-rubric.md), wait a day and mark again.

You may use documentation and AI tools. Say where you used them. You must be able to explain every line without help.

## Acceptance criteria

- `check_playbook.py identity contain.py` reports 9 of 9 checks
- Every inject has at least one decision, with a person and an accepted risk
- The plan includes the application, both Microsoft accounts and the AWS user
- The summary says what is unknown
- No action destroys evidence
