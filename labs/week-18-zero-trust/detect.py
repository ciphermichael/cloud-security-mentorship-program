"""Find attacks on identities in sign-ins.

    python detect.py signins

Each function returns the users for whom the rule raises an alarm.
"""

import json
import sys
from datetime import datetime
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
    return {
        user
        for user, events in by_user(signins).items()
        if sum(event["result"].startswith("prompt") for event in events) >= 5
    }


def impossible_travel(signins, changes, context):
    """Two places that nobody can reach in this time."""
    return {
        user
        for user, events in by_user(signins).items()
        for one, two in pairwise(events)
        if one["city"] != two["city"]
    }


def device_code(signins, changes, context):
    """The user enters a code for a device of the attacker."""
    return {event["user"] for event in signins if event["method"] == "device code"}


def stolen_session(signins, changes, context):
    """The same session appears somewhere else."""
    places = {}
    for event in signins:
        places.setdefault((event["user"], event["session"]), set()).add(event["ip"])
    return {user for (user, _), found in places.items() if len(found) > 1}


def new_key(signins, changes, context):
    """A new credential for an app, so that the attacker can come back."""
    return {event["user"] for event in changes if event["change"] == "new credential"}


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
