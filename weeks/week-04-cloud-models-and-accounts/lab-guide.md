# Lab guide: divide responsibility and accounts

<!-- lab: labs/week-04-cloud-models -->

Harbourline has moved its first systems to AWS in a hurry. Its booking system runs in the same account that controls all the others. You will work out who is responsible for what, then repair the design on paper before anyone builds more on it.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Divide responsibility | None | Free |
| 2 | Repair an organisation | None | Free |
| 3 | Compare inheritance | None | Free |
| 4 | Optional: secure your own account | AWS, Azure or Google Cloud | No charge expected |

Parts 1 to 3 run on your computer and contact no cloud service. They check a design, not a real organisation. The commands and outputs in parts 1 and 2 are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then, from the repository root:

```bash
cd labs/week-04-cloud-models
```

## Part 1: divide responsibility

**1. Fill in `matrix.csv`.** Write `customer`, `provider` or `shared` in each empty cell. Close the theory page first. Then check it:

<!-- run -->

```bash
python check_matrix.py matrix.csv | tail -n 1
```

<!-- output -->

```text
0 of 21 are correct.
```

That is the result for the empty file. Run it without `| tail -n 1` to see which cells need another look.

<details>
<summary>Completed matrix</summary>

<!-- file: matrix.csv -->

```text
area,iaas,paas,saas
customer data,customer,customer,customer
identities and users,customer,customer,customer
client devices,customer,customer,shared
applications,customer,shared,shared
network controls,customer,shared,provider
operating system,customer,provider,provider
physical hosts,provider,provider,provider
```

<!-- run -->

```bash
python check_matrix.py matrix.csv
```

<!-- output -->

```text
21 of 21 are correct.
```

</details>

**2. Decide who should have acted.** For each event, write who was responsible and what they should have done:

1. A virtual machine is taken over through a flaw in its operating system that had a patch two months ago.
2. A storage bucket with passenger lists was public.
3. A disk in a data centre failed and a managed database restarted.
4. A former employee read the company's Microsoft 365 mail.
5. A managed web platform ran an old version of a library that the application includes.

<details>
<summary>Answers</summary>

1. **Harbourline.** In IaaS the customer patches the operating system.
2. **Harbourline.** Settings and data are always the customer's.
3. **The provider** replaces the disk. **Harbourline** decides whether to pay for a standby that prevents the interruption, and whether backups are kept.
4. **Harbourline.** Identities are the customer's, even in SaaS. The account should have been closed on the last working day.
5. **Harbourline.** This is a "shared" cell. The provider patches the platform, and the customer patches what it brings, including its libraries.

</details>

## Part 2: repair an organisation

`harbourline/requirements.json` says what the company needs. `harbourline/design.json` is the present design, with one entry on each line.

**1. Draw the design** on paper from `design.json`. Mark where an attacker with control of the booking system could go next.

**2. Run the checker.**

<!-- run -->

```bash
python check_org.py harbourline
```

<!-- output -->

```text
- needs exactly one account for logs, and has 0
- harbourline-main: a management account must not run 'booking'
- payments-prod: is not limited by 'approved-regions'
- shared-test: 'payments' must not share an account
- shared-test: has no owner
- shared-test: is not limited by 'approved-regions'
- security-tools: is directly under the root, so it has no group for its rules
- security-tools: is not limited by 'protect-logs'
- sandbox-1: has no budget
- sandbox-1: is not limited by 'deny-network-links'
10 problem(s) found.
```

**3. Rank them.** Put the ten problems in the order in which you would fix them, with a reason for the first three. The checker does not rank them for you.

**4. See what limits an account.**

<!-- run -->

```bash
python check_org.py harbourline --show payments-prod
python check_org.py harbourline --show harbourline-main
```

<!-- output -->

```text
root > workloads > payments-prod
  deny-leave-organisation, from root
  protect-logs, from workloads
root > harbourline-main
  no guardrail limits this account
```

The root has a guardrail, but nothing limits `harbourline-main`. Why? What does that mean for the booking system inside it?

<details>
<summary>Answer</summary>

It is the management account, and SCPs do not limit it. A flaw in the booking website could give an attacker a foothold in the account that controls every other account, with no guardrail in the way. This is why most people would put it first in the ranking.

</details>

**5. Repair `harbourline/design.json`** until the checker finds nothing. Do not edit `requirements.json`. Plan the groups first: which accounts need the same rules?

<details>
<summary>One way to do it</summary>

<!-- file: harbourline/design.json -->

```json
[
  {"name": "root", "kind": "root", "guardrails": ["deny-leave-organisation", "protect-logs"]},
  {"name": "harbourline-main", "kind": "account", "parent": "root", "purpose": "management", "owner": "IT manager", "budget": 20},
  {"name": "security", "kind": "group", "parent": "root", "guardrails": []},
  {"name": "log-archive", "kind": "account", "parent": "security", "purpose": "logs", "owner": "Security team", "budget": 100},
  {"name": "security-tools", "kind": "account", "parent": "security", "purpose": "security", "owner": "Security team", "budget": 200},
  {"name": "workloads", "kind": "group", "parent": "root", "guardrails": ["approved-regions"]},
  {"name": "booking-prod", "kind": "account", "parent": "workloads", "purpose": "workload", "owner": "Booking team", "budget": 1200, "environment": "production", "workloads": ["booking"]},
  {"name": "booking-test", "kind": "account", "parent": "workloads", "purpose": "workload", "owner": "Booking team", "budget": 150, "environment": "non-production", "workloads": ["booking"]},
  {"name": "payments-prod", "kind": "account", "parent": "workloads", "purpose": "workload", "owner": "Payments team", "budget": 800, "environment": "production", "workloads": ["payments"]},
  {"name": "payments-test", "kind": "account", "parent": "workloads", "purpose": "workload", "owner": "Payments team", "budget": 150, "environment": "non-production", "workloads": ["payments"]},
  {"name": "sandboxes", "kind": "group", "parent": "root", "guardrails": ["deny-network-links"]},
  {"name": "sandbox-1", "kind": "account", "parent": "sandboxes", "purpose": "sandbox", "owner": "Engineering", "budget": 50}
]
```

<!-- run -->

```bash
python check_org.py harbourline
python check_org.py harbourline --show payments-prod
```

<!-- output -->

```text
0 problem(s) found.
root > workloads > payments-prod
  deny-leave-organisation, from root
  protect-logs, from root
  approved-regions, from workloads
```

Rules that everyone needs are at the root. Rules that differ are on the groups. Other designs are correct too.

</details>

**6. Plan the move.** The checker approves of the final design, but the booking system is still running in the wrong account. In your notes, write the steps to move it with little interruption, and how you would go back if it failed. Which is safer to do first: moving the workload, or setting up the log archive?

<details>
<summary>What a good answer includes</summary>

Set up the log archive and the guardrails first, because they do not touch the running system and they record what happens during the move. Build the new production account, copy the data, test, and then change DNS. Keep the old system until the new one has worked for an agreed time. Going back means changing DNS again, and you need a plan for bookings made in the meantime. Afterwards, remove the old system and any access that supported it.

</details>

**7. Question the checker.** Name three things that make an organisation unsafe that this checker cannot see.

## Part 3: compare inheritance

Do this part on paper. For each case, say what access or limit applies to the **booking production** account, subscription or project.

| Case | Provider | What is set |
| --- | --- | --- |
| A | AWS | An SCP on the Workloads OU denies `s3:DeleteBucket`. An administrator role in the account allows everything. |
| B | AWS | An SCP on the Workloads OU allows everything. The account has no roles for Maya. |
| C | Azure | Maya is Reader at the management group and has no assignment on the subscription. |
| D | Azure | Maya is Contributor at the management group. The subscription's owner "removes" her by giving her Reader on the subscription. |
| E | Google Cloud | Maya has `roles/storage.admin` on the folder. The project's allow policy does not mention her. |

<details>
<summary>Answers</summary>

- **A.** The administrator can do everything except delete buckets. The deny applies from above.
- **B.** Maya has no access. An SCP sets a maximum and grants nothing.
- **C.** Maya can read everything in the subscription. The assignment is inherited.
- **D.** Maya is still Contributor. Azure adds assignments together, so a smaller role lower down does not reduce a larger one from above. Remove the assignment at the management group.
- **E.** Maya is storage administrator in the project. Allow policies are added together, so leaving her out of the project's policy changes nothing.

B and E look alike and have opposite results. That is the difference to remember.

</details>

**Draw it once more.** Draw your repaired Harbourline design for Azure or Google Cloud. Say what you changed and why. In Azure, how do you separate production from test without a management group for each?

## Part 4, optional: secure your own account

This part has not been tested against a live account. Follow the provider's current instructions where they differ.

1. Complete the checklist in the [lab environment guide](../../docs/lab-environment-setup.md#a-safe-cloud-account), if you did not in week 1.
2. Find out where your account sits. Is it in an organisation, under a management group, or alone?
3. Write one page titled "How I get back in": what you do if you lose your phone, your password or your email. Do not write the secrets themselves.

An AWS account on the free plan [closes](https://aws.amazon.com/free/) after six months or when its credits are used, so keep nothing important in it.

## Clean up

To return the lab files to their original state, first copy your work to your portfolio repository. Then run this from the lab folder:

```bash
git restore matrix.csv harbourline/design.json
```

## Evidence to keep

- Your completed matrix, and your answers for the five events
- Your ranking of the ten problems, with reasons
- Your repaired `design.json`, the checker's output and your migration plan
- Your answers to part 3 and your drawing for a second provider

## Further challenges

- Add a rule to `check_org.py`: the owner of the log archive must not own a workload. Write a test for it.
- Find the AWS documentation for the SCP that denies leaving an organisation. Write the policy, but do not apply it.
- Estimate at what size a company should stop creating accounts by hand.
