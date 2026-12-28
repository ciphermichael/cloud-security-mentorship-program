# Lab guide: say no when you do not know

<!-- lab: labs/week-18-zero-trust -->

Harbourline has bought "Zero Trust". In fact, somebody wrote a small program that says yes or no. You will find out how many wrong requests it lets through. Then you give administrators their power for an hour, and you look for an attacker in three days of sign-ins.

| Part | Task | Needs | Cost |
| --- | --- | --- | --- |
| 1 | A decision that fails closed | Python | Free |
| 2 | Rights for a short time | Python | Free |
| 3 | Find the attacker | Python | Free |

All people and sign-ins are invented. The programs are models, so that you can see each decision. **Do not use them to protect a real system.** Use the products named in the theory for that.

The commands and outputs are tested automatically on Ubuntu.

## Setup

Follow [getting started](../../docs/getting-started.md) first, so that `python` runs Python 3.12 from the virtual environment. Then:

```bash
cd labs/week-18-zero-trust
```

## Part 1: a decision that fails closed

**1. Look at a request.** `request.json` comes from a stranger without a role, a session or a known device. They want to export all customer data:

<!-- run -->

```bash
python access.py policy.json request.json
```

<!-- output -->

```text
allow
```

Find the line in `access.py` that says yes. What did its author believe?

**2. Ask about more requests:**

<!-- run -->

```bash
python check_access.py access.py
```

<!-- output -->

```text
ok   a good request from home
ok   the crew reads the timetable with an own phone
ok   the crew does not read customer data
FAIL the office network replaces nothing: it is allowed
FAIL a resource without a rule: it is allowed
FAIL an action without a rule: it is allowed
FAIL the account was disabled: it is allowed
FAIL nobody knows whether the account is active: it is allowed
FAIL the second factor was not used: it is allowed
FAIL a code is too weak for customer data: it is allowed
FAIL there is no session at all: it is allowed
ok   the session is two hours old
FAIL the session begins in the future: it is allowed
FAIL nothing is known about the device: it is allowed
FAIL the device was checked last week: it is allowed
FAIL the risk is medium: it is allowed
FAIL the risk service does not answer: it is allowed
4 of 17 decisions are right.
```

Sort the faults into two groups: "a rule is missing", and "a rule exists, but it is silent when it does not know". Which group is larger?

**3. Repair `decide()`** until all 17 decisions are right. Do not change `policy.json`.

- Write down what must be **known to be good**, and deny everything else.
- An unknown resource or action is a reason to deny.
- Name **all** reasons, and not only the first. The person at the help desk will thank you.
- A time in the future is not a young session. It is a wrong one.

<details>
<summary>One possible repair. Try for an hour first.</summary>

<!-- file: access.py -->

```python
"""Decide on one request.

python access.py policy.json request.json
"""

import json
import sys
from datetime import datetime
from pathlib import Path

RISKS = ["low", "medium", "high"]
MFA = {"any": {"passkey", "app", "code"}, "passkey": {"passkey"}}


def minutes_ago(text, now):
    """How old is this? None if there is no usable time, or if it is in the future."""
    try:
        age = (now - datetime.fromisoformat(text)).total_seconds() / 60
    except (TypeError, ValueError):
        return None
    return age if age >= 0 else None


def decide(request, policy, now):
    """Return {"allow": True or False, "reasons": [why not, ...]}."""
    rule = policy["resources"].get(request.get("resource"))
    if rule is None:
        return {"allow": False, "reasons": ["nobody wrote a rule for this resource"]}
    person, session, device = (request.get(key) or {} for key in ("person", "session", "device"))
    # Each line is true only if we know something good. Not knowing means no.
    known = {
        "the account is not known to be active": person.get("enabled") is True,
        "the role may not do this": bool(
            set(rule["actions"].get(request.get("action"), [])) & set(person.get("roles", []))
        ),
        "there was no good second factor": session.get("mfa") in MFA.get(rule["mfa"], set()),
    }
    age = minutes_ago(session.get("started"), now)
    known["the session is too old or not known"] = (
        age is not None and age <= rule["session_minutes"]
    )
    if rule["managed_device"] is not False:
        checked = minutes_ago(device.get("checked"), now)
        known["the device is not known to be managed"] = device.get("managed") is True
        known["the device was not checked lately"] = (
            checked is not None and checked <= policy["device_check_hours"] * 60
        )
    risk = request.get("risk")
    known["the risk is too high or not known"] = (
        risk in RISKS
        and rule["highest_risk"] in RISKS
        and RISKS.index(risk) <= RISKS.index(rule["highest_risk"])
    )
    reasons = [reason for reason, good in known.items() if not good]
    return {"allow": not reasons, "reasons": reasons}


def main():
    policy, request = (json.loads(Path(name).read_text(encoding="utf-8")) for name in sys.argv[1:3])
    answer = decide(request, policy, datetime.fromisoformat(request["now"]))
    print("allow" if answer["allow"] else "deny: " + "; ".join(answer["reasons"]))


if __name__ == "__main__":
    main()
```

</details>

<!-- run -->

```bash
python check_access.py access.py | tail -n 1
python access.py policy.json request.json | tr ';' '\n'
```

<!-- output -->

```text
17 of 17 decisions are right.
deny: the account is not known to be active
 the role may not do this
 there was no good second factor
 the session is too old or not known
 the device is not known to be managed
 the device was not checked lately
 the risk is too high or not known
```

**Answer in your notes:** the risk service is down on the busiest day of the summer. What happens to the crew and to the office? Who decides whether this is acceptable, and when?

Should the person who was denied see all these reasons? Who should?

## Part 2: rights for a short time

`broker.py` gives powerful roles. `roles.json` says who may ask, who may approve, and for how long:

<!-- run -->

```bash
python check_broker.py broker.py
```

<!-- output -->

```text
ok   a good request works after the approval
FAIL the role ends by itself: the role is still active
FAIL nobody approves their own request: lee approved lee
FAIL only the right people approve: lee may not approve this role
FAIL only the right people ask: lee may not ask for this role
FAIL the time has a limit: 600 minutes are accepted
FAIL a reason is needed: nobody will know why
FAIL an old request does not wait for ever: a request from the morning still works
FAIL a role can be taken away: a role that was taken away is active
FAIL the emergency access works and ends: it does not end
FAIL a hurry is not an emergency: kim got it too
FAIL the log tells the whole story: expected asked, refused, approved, revoked, emergency
1 of 12 checks pass.
```

Repair the class `Broker` until all 12 checks pass:

- The time begins with the approval, and it ends without a visit from anybody.
- Nobody approves their own request, and a request does not wait for ever.
- The emergency access needs no approval, but it has its own list of people, a short time and an **alarm**.
- Write down what was refused too. An attacker tries before they succeed.

<details>
<summary>One possible broker. Try for an hour first.</summary>

<!-- file: broker.py -->

```python
"""Give powerful roles for a short time.

The checker calls ask(), approve(), emergency(), revoke() and may(). Times are
datetime objects. Every method gets the time, so that tests need not wait.
"""

import json
from datetime import timedelta


class Broker:
    def __init__(self, settings):
        self.settings = settings
        self.grants = {}
        self.log = []  # Write down everything that somebody may ask about later.

    def write(self, now, event, **details):
        self.log.append({"at": now.isoformat(), "event": event, **details})

    def refuse(self, now, why, **details):
        self.write(now, "refused", why=why, **details)

    def new(self, person, role, reason, minutes, now, state):
        number = len(self.grants) + 1
        self.grants[number] = {
            "person": person, "role": role, "reason": reason, "asked": now,
            "minutes": minutes, "ends": None, "state": state,
        }  # fmt: skip
        return number

    def ask(self, person, role, reason, minutes, now):
        """Return the number of the request, or None if it is refused."""
        rule = self.settings["roles"].get(role)
        details = {"person": person, "role": role, "reason": reason, "minutes": minutes}
        if rule is None or person not in rule["may_ask"]:
            self.refuse(now, "this person may not ask for the role", **details)
        elif not reason.strip():
            self.refuse(now, "there is no reason", **details)
        elif not 0 < minutes <= rule["longest_minutes"]:
            self.refuse(now, "the time is not allowed", **details)
        else:
            number = self.new(person, role, reason, minutes, now, "asked")
            self.write(now, "asked", number=number, **details)
            return number
        return None

    def approve(self, number, approver, now):
        """Return True if the role is active now."""
        grant = self.grants.get(number)
        why = ""
        if grant is None or grant["state"] != "asked":
            why = "there is no open request"
        elif approver == grant["person"]:
            why = "nobody approves their own request"
        elif approver not in self.settings["roles"][grant["role"]]["may_approve"]:
            why = "this person may not approve"
        elif now - grant["asked"] > timedelta(minutes=self.settings["request_minutes"]):
            why = "the request is too old"
        if why:
            self.refuse(now, why, number=number, by=approver)
            return False
        self.start(grant, now)
        self.write(now, "approved", number=number, by=approver, ends=grant["ends"].isoformat())
        return True

    def start(self, grant, now):
        # The time begins with the approval, so that waiting costs nothing.
        grant["state"] = "active"
        grant["ends"] = now + timedelta(minutes=grant["minutes"])

    def emergency(self, person, reason, minutes, now):
        """At night nobody may answer. Return the number, or None if refused."""
        rule = self.settings["emergency"]
        details = {"person": person, "reason": reason, "minutes": minutes}
        allowed = person in rule["people"] and 0 < minutes <= rule["longest_minutes"]
        if not allowed or not reason.strip():
            self.refuse(now, "this emergency access is not allowed", **details)
            return None
        number = self.new(person, rule["role"], reason, minutes, now, "active")
        self.start(self.grants[number], now)
        self.write(now, "EMERGENCY", number=number, role=rule["role"], alarm=True, **details)
        return number

    def revoke(self, number, by, now):
        self.grants[number]["state"] = "revoked"
        self.write(now, "revoked", number=number, by=by)

    def may(self, person, role, now):
        """Has this person the role at this moment?"""
        return any(
            grant["person"] == person
            and grant["role"] == role
            and grant["state"] == "active"
            and now < grant["ends"]
            for grant in self.grants.values()
        )


def load(path):
    with open(path, encoding="utf-8") as file:
        return Broker(json.load(file))
```

</details>

<!-- run -->

```bash
python check_broker.py broker.py | tail -n 1
```

<!-- output -->

```text
12 of 12 checks pass.
```

**Answer in your notes:** the log lives inside the program. Kim is a network administrator for an hour. What must be true about the log, so that Kim cannot change it?

## Part 3: find the attacker

`signins/` holds three days of sign-ins, some changes, and what the company knows about itself. `detect.py` has five simple rules:

<!-- run -->

```bash
python check_detect.py detect.py signins
```

<!-- output -->

```text
attack      device code: eli
FALSE ALARM device code: room-mull
FALSE ALARM impossible travel: bo
FALSE ALARM impossible travel: cy
attack      impossible travel: dee
FALSE ALARM impossible travel: eli
attack      new key: lee
FALSE ALARM new key: release-pipeline
FALSE ALARM push fatigue: ann
attack      push fatigue: lee
attack      stolen session: bo
FALSE ALARM stolen session: fay
5 of 5 attacks found, 7 false alarm(s).
```

All attacks are found. But seven alarms are wrong, every three days. After two weeks nobody reads them any more.

**1. For each false alarm,** open `signins/signins.json` and explain in one sentence what really happened.

**2. Improve the rules** until only the five attacks remain. Do not write the name of a person into a rule. Use what makes the two cases different:

- `context.json` knows the address of the VPN, the shared screens, the accounts of the pipeline and the position of each city.
- `kilometres()` is ready to use. An aeroplane flies about 900 kilometres in an hour.
- Prompts are suspicious if they are close together **and** somebody says yes in the end.

<details>
<summary>What really happened</summary>

| Alarm | Innocent reason |
| --- | --- |
| device code: room-mull | A screen in a meeting room, with a managed device |
| impossible travel: bo | The VPN has its exit in Toronto |
| impossible travel: cy | An evening flight to Lisbon |
| impossible travel: eli | Oban and Glasgow are close. Eli's sign-in is still an attack, but another one. |
| new key: release-pipeline | It changes its keys every week |
| push fatigue: ann | A phone without signal, five times in one day |
| stolen session: fay | The same phone, first at home and then outside |

</details>

<details>
<summary>One possible set of rules. Try for an hour first.</summary>

<!-- file: detect.py -->

```python
"""Find attacks on identities in sign-ins.

    python detect.py signins

Each function returns the users for whom the rule raises an alarm.
"""

import json
import sys
from datetime import datetime, timedelta
from itertools import pairwise
from math import asin, cos, radians, sin, sqrt
from pathlib import Path


def when(event):
    return datetime.fromisoformat(event["time"])


def kilometres(one, two):
    (lat1, lon1), (lat2, lon2) = ([radians(x) for x in place] for place in (one, two))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * asin(sqrt(h))


def by_user(events):
    users = {}
    for event in events:
        users.setdefault(event["user"], []).append(event)
    return users


def push_fatigue(signins, changes, context):
    """Somebody sends prompts until the user says yes."""
    found = set()
    for user, events in by_user(signins).items():
        for yes in events:
            if yes["result"] != "success":
                continue
            start = when(yes) - timedelta(minutes=10)
            prompts = [
                event
                for event in events
                if event["result"].startswith("prompt") and start <= when(event) <= when(yes)
            ]
            if len(prompts) >= 5:
                found.add(user)
    return found


def impossible_travel(signins, changes, context):
    """Two places that nobody can reach in this time."""
    found = set()
    # The address of the company VPN says nothing about where the person is.
    places = [
        event
        for event in signins
        if event["result"] == "success" and event["ip"] not in context["company_vpn"]
    ]
    for user, events in by_user(places).items():
        for one, two in pairwise(events):
            distance = kilometres(context["cities"][one["city"]], context["cities"][two["city"]])
            hours = max((when(two) - when(one)).total_seconds() / 3600, 1 / 60)
            if distance > 500 and distance / hours > 900:
                found.add(user)
    return found


def device_code(signins, changes, context):
    """The user enters a code for a device of the attacker."""
    return {
        event["user"]
        for event in signins
        if event["method"] == "device code"
        and event["result"] == "success"
        and not (event["user"] in context["shared_screens"] and event["managed"])
    }


def stolen_session(signins, changes, context):
    """The same session appears on another device."""
    devices = {}
    for event in signins:
        devices.setdefault((event["user"], event["session"]), set()).add(event["device"])
    return {user for (user, _), found in devices.items() if len(found) > 1}


def new_key(signins, changes, context):
    """A new credential for an app, so that the attacker can come back."""
    return {
        event["user"]
        for event in changes
        if event["change"] == "new credential" and event["user"] not in context["release_accounts"]
    }


RULES = {
    "push fatigue": push_fatigue,
    "impossible travel": impossible_travel,
    "device code": device_code,
    "stolen session": stolen_session,
    "new key": new_key,
}


def alarms(folder):
    data = [
        json.loads((Path(folder) / f"{name}.json").read_text(encoding="utf-8"))
        for name in ("signins", "changes", "context")
    ]
    return {(name, user) for name, rule in RULES.items() for user in rule(*data)}


if __name__ == "__main__":
    for rule, name in sorted(alarms(sys.argv[1])):
        print(f"{rule}: {name}")
```

</details>

<!-- run -->

```bash
python check_detect.py detect.py signins
```

<!-- output -->

```text
attack      device code: eli
attack      impossible travel: dee
attack      new key: lee
attack      push fatigue: lee
attack      stolen session: bo
5 of 5 attacks found, 0 false alarm(s).
```

**3. Tell the story of `lee`** in five lines, with times. Then write down the first three things that you would do, in order, and who must agree to each.

**4. Look for your own holes.** The attacker reads your rules. How would they stay invisible for `impossible travel` and for `device code`?

## Clean up

Nothing runs in the cloud. To begin again, run `git restore .` in this folder.

## Evidence to keep

- Your three programs and the output of the three checkers
- Your two groups of faults from part 1
- Your explanations for the false alarms, and the story of `lee`
- Your notes on the questions

## Further challenges

- Many refused prompts without a success are still interesting. Which reaction is right for an **attempt**?
- Write `stolen_session` in KQL, with the runner from [week 10](../week-10-siem-and-kql/README.md).
- Add a rule to the broker: if the risk of a person becomes high, their active role ends at once. Write the test first.
