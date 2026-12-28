# Theory: incident response and safe automation

Read each section before the lab part named in the [schedule](README.md#schedule). Vendor facts were checked on 28 December 2026.

## 1. Leading an incident

An **event** is something that happened. An **alert** is a tool's opinion about it. An **incident** is when a person decides that the organisation's data or systems are, or may be, harmed. Declare it early. Closing an incident that was nothing costs an hour. Declaring a real one three days late costs far more.

The current NIST guide is [SP 800-61 Revision 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) from April 2025. It replaces Revision 2, whose four-phase circle you still see in many courses. The new one follows the Cybersecurity Framework: Govern, Identify and Protect prepare you, and Detect, Respond and Recover handle the incident.

```mermaid
flowchart LR
    A[Triage<br>is it real?] --> B[Declare<br>roles, channel, log]
    B --> C[Scope<br>which ways in?]
    C --> D[Save evidence]
    D --> E[Contain]
    E --> F[Remove and recover]
    F --> G[Review]
    E -->|new findings| C
```

Reading the diagram:

- **Loop:** containment nearly always shows something new. You go back to the scope more than once.
- **Trust boundary:** from "Declare" on, assume that the attacker can read normal mail and chat.
- **Failure:** the most expensive mistake is going from triage straight to containment, without knowing the other ways in.

### Four roles

| Role | Does | Does not |
| --- | --- | --- |
| Incident lead | Decides, sets priorities, keeps the overview | Investigate |
| Investigator | Finds facts, saves evidence | Change systems without telling the lead |
| Communicator | Speaks to managers, staff, customers, authorities | Guess |
| Scribe | Writes the decision log | Leave out the mistakes |

In a small company one person has several roles. Say aloud which one you have now. The **approver** of a risky action should be a different person from the one who asks for it.

### The decision log

One line per decision, while it happens:

| Time (UTC) | What we knew | Decision | Who decided | Risk that we accept |
| --- | --- | --- | --- | --- |
| 15 Dec, 10:10 | Booking sync has two secrets, and one is the attacker's | Remove the newer secret only | Ana | A token that was already issued works until it expires |

It helps you hand over at night, and it is the best source for the review. Never correct an old line. Add a new one.

### Communication

- Use a channel that the attacker cannot read, such as phones or accounts outside the affected system. Agree on it **before** you need it.
- Say what you know, what you do not know, and when you will speak again.
- Personal data may bring legal duties. In the United Kingdom, for example, a reportable breach must be reported to the ICO [within 72 hours of becoming aware of it](https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/). Whether it is reportable is a decision for the data protection lead or a lawyer. Your work is to give them facts early.

## 2. Evidence and containment

### Evidence comes first, with one exception

Save what your next action would change or destroy:

- **Server:** snapshots of all disks, its security groups, role, tags and network addresses. Memory is lost when the server stops, so do not stop or terminate it.
- **Identity:** its policies, groups, keys, MFA methods and sessions, exactly as they are.
- **Logs:** a copy of the relevant days, in a place where the compromised identities cannot write.

An EBS snapshot shows the disk [at the moment when you start it](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-creating-snapshot.html). You do not have to wait for `completed` before you isolate the server, and with a large disk you should not. You do have to notice an `error`, and to check for `completed` before anybody deletes anything.

**The exception:** if harm is happening now, such as files being encrypted or deleted, contain first. A person decides this and writes it in the log. Automation should not.

### What each action does, and what it leaves open

| Target | Containment | What it does not stop |
| --- | --- | --- |
| EC2 instance | Replace its security groups with one that allows nothing | Connections that already exist and are tracked. The role's credentials, if they were copied. |
| IAM access key | Set it to `Inactive`. Do not delete it. | Temporary credentials that were made with it |
| IAM user | A policy that denies everything | Roles that the user has already entered |
| IAM role | [Revoke older sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html): deny everything where `aws:TokenIssueTime` is earlier than now | New sessions. It also cuts off honest users of the role until they get new credentials. |
| Entra ID user | Block sign-in, reset the password, [revoke sessions](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access), remove unknown MFA methods | Access tokens that were already issued, for a short time. Applications that the user agreed to. |
| Application | Remove the secret or the consent, or disable it | Tokens that were already issued, until they expire |
| Shared snapshot | Remove the sharing | Copies that were already made |

The first row surprises many people. AWS says that [tracked connections continue](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html) after you change a security group, until they time out. So an attacker with an open session may stay connected to the "isolated" server. A network ACL also stops existing connections, but it applies to the whole subnet. Check with flow logs whether traffic has really stopped.

### Close every door at the same time

If you close one of three ways in, the attacker notices and uses another. Prepare all the actions, get them approved, and then do them within minutes. The exception is a door through which harm is happening now.

### Never do this

- **Terminate the server.** The evidence goes with it.
- **Delete the user or key.** You lose its history, and an innocent system may stop.
- **Isolate and take snapshots at the same time.** You cannot know which came first.
- **Sign in to a compromised server with an administrator account.** You may give the attacker your credentials.
- **Attack back.** It is illegal in many countries, and the address usually belongs to another victim.

## 3. Safe automation

Automation is fast in both directions. A script that isolates any server that has an alert is a gift: an attacker only has to cause an alert on your payment system.

| Rule | In practice | Question |
| --- | --- | --- |
| Dry run is the default | Without `apply=True` nothing changes | Can I read the plan before it happens? |
| Explicit scope | Named account, one named resource, protected resources are refused | What is the most that it can break? |
| Approval | From another person, for this incident and this resource, and with an end time | Who said yes, and to what? |
| Evidence first | Saved and checked, or the playbook stops | What do we lose if we go on? |
| Audit log | Written **before** and after each change | If it stops half way, do I know where? |
| Visible failure | Never "contained" unless it was checked | Who hears about it? |
| Rollback | Restores the exact state before, and only what the playbook changed | Have we tested it? |

```mermaid
flowchart TD
    R[Request] --> S{In scope and<br>not protected?}
    S -->|no| X[Refuse and record]
    S -->|yes| P[Plan]
    P --> D{Apply?}
    D -->|no| E[Show plan, stop]
    D -->|yes| A{Approval valid?}
    A -->|no| X
    A -->|yes| V[Save evidence]
    V --> W[Save the way back]
    W --> C[Contain]
    C --> K{Check: is it<br>really contained?}
    K -->|no| F[Fail loudly:<br>a person decides]
    K -->|yes| O[Contained]
    V -->|error| F
```

Reading the diagram:

- **Decisions:** scope is checked before approval. Even an approval cannot make a protected server a target.
- **Order:** the way back is saved **before** the change. Afterwards the old state is gone.
- **Failure:** an unknown state is a failure. The playbook does not try to be clever, and it tells a person.

### Three details that people forget

1. **Running twice.** The second run finds the quarantine group on the server. If it saves that as "the original", the way back is lost.
2. **Rollback is also dangerous.** It can give an attacker their access back. It needs an approval too.
3. **The playbook's own role.** It can isolate servers and block users, so it is a target. Give it only the actions that it needs, protect its audit log from itself, and create an alert for its use outside an incident.

### What to automate

Start with things that cannot harm: collecting facts, saving evidence, opening the ticket, calling a person. Automate containment without a person only when a wrong decision is cheap and easy to undo, for example for a test server. Even then keep the scope, the log and the rollback.

## 4. Recovery and review

**Recovery** means going back to a state that you trust. Build the server again from code instead of cleaning it. Replace every secret that the attacker could have read. Then watch closely for some weeks for the same behaviour. Decide in advance who may say that the incident is closed.

The **review** takes place within two weeks, with the people who were there. It is [blameless](https://sre.google/sre-book/postmortem-culture/): it asks how the system made the mistake easy, not who made it. People who fear punishment stop telling you things.

| Weak finding | Better finding |
| --- | --- |
| Ben made a key for `backup-svc` | A single sign-in from a new device was enough to make a key, and nobody was told |
| We should be more careful | Alert when a key is created. Owner: Ana. Until 15 January. We test it with last week's data. |

Each action needs an owner, a date, and a test that shows it works. Three finished actions are better than twenty on a list.

Useful times are: from the first event to the first alert, from the alert to a person, from the person to containment. Do not compare them with other companies. Compare them with your last exercise.

### Practise

In a **tabletop exercise** a group talks through an incident while a moderator gives new facts, called **injects**. It costs an hour and finds missing phone numbers, unclear authority and forgotten systems. That is the purpose. It is not an exam.

## Key points

- Declare early, give out roles, and write down decisions as you make them.
- Save evidence first, unless harm is happening now. A person decides that.
- Find all the ways in, and close them together.
- Know what your containment does not stop.
- A playbook without a dry run, scope, approval, log and tested rollback is a second incident.
- A review ends with few actions, each with an owner, a date and a test.
