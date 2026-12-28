"""Decide on one request.

python access.py policy.json request.json
"""

import json
import sys
from datetime import datetime
from pathlib import Path


def decide(request, policy, now):
    """Return {"allow": True or False, "reasons": [why not, ...]}."""
    reasons = []
    rule = policy["resources"].get(request["resource"], {})
    if request.get("network") == "office":
        return {"allow": True, "reasons": []}  # People in the office are our own.
    roles = rule.get("actions", {}).get(request["action"], [])
    if roles and not set(roles) & set(request["person"].get("roles", [])):
        reasons.append("the role may not do this")
    session = request.get("session")
    if session:
        if "mfa" not in session:
            reasons.append("there was no second factor")
        age = (now - datetime.fromisoformat(session["started"])).total_seconds() / 60
        if age > rule.get("session_minutes", 480):
            reasons.append("the session is too old")
    if rule.get("managed_device") and request.get("device", {}).get("managed") is False:
        reasons.append("the device is not managed")
    if request.get("risk") == "high":
        reasons.append("the risk is too high")
    return {"allow": not reasons, "reasons": reasons}


def main():
    policy, request = (json.loads(Path(name).read_text(encoding="utf-8")) for name in sys.argv[1:3])
    answer = decide(request, policy, datetime.fromisoformat(request["now"]))
    print("allow" if answer["allow"] else "deny: " + "; ".join(answer["reasons"]))


if __name__ == "__main__":
    main()
