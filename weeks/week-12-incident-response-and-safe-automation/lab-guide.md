# Lab guide: contain without breaking

<!-- lab: labs/week-12-incident-response -->

It is Tuesday 15 December, 10:00. Your report from last week is on the table at Harbourline. The attacker still has access, and this morning the credentials of the server `i-0prod` were used from outside AWS, for the second time this month. Ana leads the incident. You investigate, and you will write the playbook.

| Part | Task | Account needed | Cost |
| --- | --- | --- | --- |
| 1 | Write a containment plan | None | Free |
| 2 | See what is wrong with an unsafe playbook | None | Free |
| 3 | Write a safe one | None | Free |
| 4 | Make it fail, and hold the review | None | Free |

The cloud in this lab is a small model in [`kit.py`](../../labs/week-12-incident-response/kit.py). Nothing contacts AWS, and no part of this lab has been run in a real account. The commands and outputs in parts 2 to 4 are tested automatically on Ubuntu.

**Do not run a playbook from this lab against a real account.** Part 4 lists what the model leaves out.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-12-incident-response
```

## Part 1: the containment plan

**1. List the open doors.** Take your timeline from week 11. Write down each way in that the attacker had or may still have. There are at least six, with today's server.

**2. Complete this table** for each door:

| Door | Evidence to save first | Action | What it does not stop | Who could be hurt by it | How to undo it |
| --- | --- | --- | --- | --- | --- |

**3. Choose the order.** Which actions must happen within the same few minutes? Is there one that cannot wait for the others?

**4. Choose people.** Who approves? Ben came back from holiday yesterday, and his account was used. May he help? By which channel do you talk to him?

<details>
<summary>One possible plan. Finish yours first.</summary>

| Door | Save first | Action | What stays open |
| --- | --- | --- | --- |
| Erin's account, with an unknown MFA method | List of methods, sign-ins | Block sign-in, remove the unknown method, revoke sessions, then help Erin register again in person | Access tokens, for a short time |
| New secret on Booking sync | List of secrets with their dates | Remove only the secret from 7 December. The real integration uses the older one. | Tokens until they expire. What it read is unknown. |
| Ben's account | Sign-ins, audit log | As for Erin | As for Erin |
| New key for `backup-svc` | Keys, policies, last use | Set the **new** key to `Inactive`. The old one runs the backups. | Temporary credentials made with the key, so also deny older sessions |
| Snapshot shared with 999988887777 | The sharing settings | Remove the sharing | A copy may exist. Treat the booking data as taken. |
| Server `i-0prod` and its role | Snapshots, security groups | Isolate the server, revoke the role's older sessions | Tracked connections |

All the actions are prepared, approved and then done together. The shared snapshot can go first if the lead accepts that the attacker may notice: removing it costs nobody anything.

Ben is a witness and not a suspect, but his account and his laptop cannot be trusted. Call him by phone. Ana approves, and somebody else must approve what Ana asks for herself.

Isolating `i-0prod` stops part of the booking site. Someone who is responsible for the business must know this before it happens, and not after.

</details>

## Part 2: an unsafe playbook

**1. Read** `respond_naive.py`. Somebody wrote it at night. Find at least five faults before you go on.

**2. Watch it succeed.** The drill makes change number 2, a snapshot, fail:

<!-- run -->

```bash
python drill.py server respond_naive.py --fail 2
```

<!-- output -->

```text
result: contained
-- the account now
{
  "security_groups": [
    "sg-quarantine"
  ],
  "volumes": [
    "vol-0root",
    "vol-0data"
  ],
  "tags": {
    "Name": "booking-api"
  }
}
```

Three things are wrong here. The word `--apply` was not in the command. No disk has a snapshot, because the script gave up after the first error. And the last line of the playbook still says `contained`.

**3. Run the checks:**

<!-- run -->

```bash
python check_playbook.py server respond_naive.py
```

<!-- output -->

```text
FAIL does nothing without apply: it changed the account without apply=True: set_security_groups
FAIL stays inside its scope: the account is outside the scope, and it acted
FAIL needs a valid approval: there is no approval, and it acted
ok   contains only the target
FAIL saves evidence first: it isolated the server before all the snapshots were made
FAIL writes an audit log: 3 change(s), but 0 started and 0 done in the audit log
FAIL handles every failure: set_security_groups failed, and it still returned 'contained'
FAIL can go back: rollback changed the account without apply=True
FAIL can run twice: after two runs, rollback did not restore the start
1 of 9 checks pass.
```

For each line that fails, write down what it could mean at Harbourline on a bad day.

**4. Look at the request** in `server.json`. Which fields say what is allowed? What would an attacker have to change?

## Part 3: a safe playbook

Create `respond.py` with two functions:

```python
def respond(cloud, request, audit, apply=False): ...
def rollback(cloud, request, audit, apply=False): ...
```

- They return `"planned"`, `"contained"` or `"restored"`.
- If something is not allowed, write a line with the status `refused` and raise `Refused`.
- If a call fails, let the `CloudError` go on to the caller. Do not hide it.
- `with audit.step("isolate", name):` writes `started` and then `done` or `failed`.

Work in this order, and run the checks after each step:

1. Read the server, check the scope, write the plan, and stop if `apply` is not set.
2. Check the approval: does it exist, and is it for this incident, this server, from another person, and still valid?
3. Start a snapshot of each volume, and stop if its state is `error`.
4. Save the security groups in a tag. What must happen in a second run?
5. Isolate, and read the server again to check.
6. Write the rollback.

```bash
python check_playbook.py server respond.py
```

<details>
<summary>One possible playbook. Try for two hours first.</summary>

<!-- file: respond.py -->

```python
"""Isolate a server, after saving evidence and with approval."""

import json
from datetime import datetime

from kit import QUARANTINE_GROUP, CloudError, Refused

SAVED = "ir-original-groups"


def check_scope(cloud, request, audit, server):
    problem = ""
    if cloud.account() not in request["scope"]["accounts"]:
        problem = "the account is not in scope"
    elif request["scope"]["protected_tag"] in server["tags"]:
        problem = "this server is protected"
    refuse_if(problem, request, audit)


def check_approval(request, audit):
    approval = request["approval"]
    problem = ""
    if not approval:
        problem = "there is no approval"
    elif approval["incident"] != request["incident"]:
        problem = "the approval is for another incident"
    elif approval["instance"] != request["instance"]:
        problem = "the approval is for another server"
    elif approval["approver"] == request["requested_by"]:
        problem = "you cannot approve your own request"
    elif datetime.fromisoformat(approval["expires"]) <= datetime.fromisoformat(request["now"]):
        problem = "the approval has expired"
    refuse_if(problem, request, audit)


def refuse_if(problem, request, audit):
    if problem:
        audit.write("decide", request["instance"], "refused", reason=problem)
        raise Refused(problem)


def respond(cloud, request, audit, apply=False):
    name = request["instance"]
    server = cloud.describe_instance(name)
    check_scope(cloud, request, audit, server)
    audit.write("isolate", name, "planned", groups=server["security_groups"])
    if not apply:
        return "planned"
    check_approval(request, audit)

    # Evidence first. A snapshot shows the disk at the moment when it was started.
    for volume in server["volumes"]:
        with audit.step("snapshot", volume):
            snapshot = cloud.create_snapshot(volume, f"{request['incident']} {name}")
            if cloud.snapshot_state(snapshot) == "error":
                raise CloudError(f"{snapshot} failed, so a person must decide")

    # The way back. Never replace the first note, or a second run would lose it.
    if SAVED not in server["tags"]:
        with audit.step("save groups", name, groups=server["security_groups"]):
            cloud.tag("instances", name, SAVED, json.dumps(server["security_groups"]))

    with audit.step("isolate", name):
        cloud.set_security_groups(name, [QUARANTINE_GROUP])
        if cloud.describe_instance(name)["security_groups"] != [QUARANTINE_GROUP]:
            raise CloudError("the server is not isolated")
    return "contained"


def rollback(cloud, request, audit, apply=False):
    name = request["instance"]
    server = cloud.describe_instance(name)
    check_scope(cloud, request, audit, server)
    saved = server["tags"].get(SAVED)
    audit.write("restore", name, "planned", groups=saved)
    if not apply:
        return "planned"
    check_approval(request, audit)
    if saved is None:
        return "restored"  # Nothing was isolated, so nothing needs to go back.
    with audit.step("restore groups", name, groups=saved):
        cloud.set_security_groups(name, json.loads(saved))
    with audit.step("remove note", name):
        cloud.untag("instances", name, SAVED)
    return "restored"
```

</details>

**Read the plan first:**

<!-- run -->

```bash
python drill.py server respond.py
```

<!-- output -->

```text
planned  isolate: i-0prod  {"groups": ["sg-booking-api", "sg-monitoring"]}
result: planned
-- the account now
{
  "security_groups": [
    "sg-booking-api",
    "sg-monitoring"
  ],
  "volumes": [
    "vol-0root",
    "vol-0data"
  ],
  "tags": {
    "Name": "booking-api"
  }
}
```

**Then apply it,** with the approval from `server.json`:

<!-- run -->

```bash
python drill.py server respond.py --apply
```

<!-- output -->

```text
planned  isolate: i-0prod  {"groups": ["sg-booking-api", "sg-monitoring"]}
started  snapshot: vol-0root
done     snapshot: vol-0root
started  snapshot: vol-0data
done     snapshot: vol-0data
started  save groups: i-0prod  {"groups": ["sg-booking-api", "sg-monitoring"]}
done     save groups: i-0prod
started  isolate: i-0prod
done     isolate: i-0prod
result: contained
-- the account now
{
  "security_groups": [
    "sg-quarantine"
  ],
  "volumes": [
    "vol-0root",
    "vol-0data"
  ],
  "tags": {
    "Name": "booking-api",
    "ir-original-groups": "[\"sg-booking-api\", \"sg-monitoring\"]"
  }
}
```

<!-- run -->

```bash
python check_playbook.py server respond.py
```

<!-- output -->

```text
ok   does nothing without apply
ok   stays inside its scope
ok   needs a valid approval
ok   contains only the target
ok   saves evidence first
ok   writes an audit log
ok   handles every failure
ok   can go back
ok   can run twice
9 of 9 checks pass.
```

## Part 4: failure and review

**1. Let the most important step fail,** and go back:

<!-- run -->

```bash
python drill.py server respond.py --apply --fail 4 --rollback
```

<!-- output -->

```text
planned  isolate: i-0prod  {"groups": ["sg-booking-api", "sg-monitoring"]}
started  snapshot: vol-0root
done     snapshot: vol-0root
started  snapshot: vol-0data
done     snapshot: vol-0data
started  save groups: i-0prod  {"groups": ["sg-booking-api", "sg-monitoring"]}
done     save groups: i-0prod
started  isolate: i-0prod
failed   isolate: i-0prod  {"error": "set_security_groups failed: the service is unavailable"}
result: CloudError: set_security_groups failed: the service is unavailable
-- rollback
planned  restore: i-0prod  {"groups": "[\"sg-booking-api\", \"sg-monitoring\"]"}
started  restore groups: i-0prod  {"groups": "[\"sg-booking-api\", \"sg-monitoring\"]"}
done     restore groups: i-0prod
started  remove note: i-0prod
done     remove note: i-0prod
result: restored
-- the account now
{
  "security_groups": [
    "sg-booking-api",
    "sg-monitoring"
  ],
  "volumes": [
    "vol-0root",
    "vol-0data"
  ],
  "tags": {
    "Name": "booking-api"
  }
}
```

Compare this with part 2. The word `contained` does not appear. A person at two in the morning can see where it stopped.

**2. Break your own playbook.** Remove one safety rule, for example the check of the approver, and run the checks. Put it back. Do this for three rules. A check that never fails tells you nothing.

**3. Find what the model leaves out.** Write one sentence on each:

- Connections that were open when the server was isolated
- The role's credentials that were copied outside AWS
- An Auto Scaling group that sees an "unhealthy" server and terminates it
- A snapshot that is encrypted with a key that the investigators cannot use
- Two people who run the playbook at the same moment
- A security group in the quarantine that someone has changed

<details>
<summary>Check your sentences</summary>

- Tracked connections continue until they time out. Check the flow logs, and consider a network ACL.
- Isolation does not touch them. Revoke the role's older sessions as well.
- The evidence would disappear. Take the server out of the group first, and keep it running.
- Test the access to evidence before you need it. A key policy can make a perfect snapshot useless.
- The approval could be used twice, and the second run could save the wrong state. A real playbook needs a lock.
- The server would not be isolated. Check the rules of the quarantine group, not only its name.

</details>

**4. Hold the review.** Take your timeline from week 11. Write three findings without a person's name in them. For each, write one action with an owner, a date and a test.

## Clean up

Delete `respond.py` if you do not want to keep it. Git ignores it here, so copy it to your portfolio first. There is nothing in a cloud to remove.

## Evidence to keep

- Your containment plan, with the order and the approver
- Your `respond.py` and the output of the checks
- What happened when you removed each of three safety rules
- Your sentences on the limits of the model
- Three findings with actions

## Further challenges

- Add a limit: the playbook refuses to isolate more than two servers in one hour, whatever the approvals say. Why is this useful?
- Add a function that adds a policy to revoke the older sessions of the role `booking-api`. The checker knows nothing about it, so write your own test.
- Design where the audit log goes, so that the playbook can write to it and cannot change it. Use week 8.
