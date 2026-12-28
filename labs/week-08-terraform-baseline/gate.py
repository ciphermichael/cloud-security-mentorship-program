"""Stop a Terraform plan that deletes something without approval.

    terraform show -json plan.tfplan > plan.json
    python gate.py plan.json
    python gate.py plan.json --approve aws_s3_bucket.old

Exit codes: 0 nothing is deleted without approval, 1 approval is needed,
2 the plan could not be read. A plan file can contain secrets, so this prints
only addresses and actions.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Find deletions in a Terraform plan.")
    parser.add_argument("plan", type=Path, help="output of 'terraform show -json'")
    parser.add_argument("--approve", action="append", default=[], metavar="ADDRESS")
    options = parser.parse_args()
    try:
        plan = json.loads(options.plan.read_text(encoding="utf-8"))
        if plan["errored"] or not plan["complete"]:
            raise ValueError("the plan is not complete")
        changes = [
            (change["address"], change["change"]["actions"])
            for change in plan.get("resource_changes", [])
            if change["change"]["actions"] not in (["no-op"], ["read"])
        ]
    except KeyError as error:
        print(f"error: this is not a Terraform plan, {error} is missing", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    blocked = 0
    for address, actions in changes:
        deletes = "delete" in actions
        name = "replace" if deletes and "create" in actions else "/".join(actions)
        note = ""
        if deletes:
            approved = address in options.approve
            blocked += not approved
            note = ": approved" if approved else ": NEEDS APPROVAL"
        print(f"{name} {address}{note}")
    unused = set(options.approve) - {address for address, _ in changes}
    for address in sorted(unused):
        print(f"warning: {address} was approved but is not in the plan")
    print(f"{len(changes)} change(s), {blocked} need approval.")
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
