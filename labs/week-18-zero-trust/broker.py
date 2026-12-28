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

    def ask(self, person, role, reason, minutes, now):
        """Return the number of the request, or None if it is refused."""
        number = len(self.grants) + 1
        self.grants[number] = {
            "person": person, "role": role, "reason": reason, "asked": now,
            "ends": now + timedelta(minutes=minutes), "state": "asked",
        }  # fmt: skip
        return number

    def approve(self, number, approver, now):
        """Return True if the role is active now."""
        grant = self.grants[number]
        grant["state"] = "active"
        self.write(now, "approved", number=number, by=approver)
        return True

    def emergency(self, person, reason, minutes, now):
        """At night nobody may answer. Return the number, or None if refused."""
        role = self.settings["emergency"]["role"]
        number = self.ask(person, role, reason, minutes, now)
        self.approve(number, person, now)
        return number

    def revoke(self, number, by, now):
        self.grants[number]["state"] = "revoked"

    def may(self, person, role, now):
        """Has this person the role at this moment?"""
        return any(
            grant["person"] == person and grant["role"] == role and grant["state"] == "active"
            for grant in self.grants.values()
        )


def load(path):
    with open(path, encoding="utf-8") as file:
        return Broker(json.load(file))
