"""Check a network plan against its requirements.

python check_plan.py assignment/plan.json
"""

from __future__ import annotations

import ipaddress
import json
import sys
from collections.abc import Iterator
from itertools import combinations
from pathlib import Path
from typing import Any

AWS_RESERVED = 5  # AWS keeps five addresses in every subnet


def problems(plan: dict[str, Any], needs: dict[str, Any]) -> Iterator[str]:
    vpc = ipaddress.ip_network(needs["vpc"])
    subnets = {name: ipaddress.ip_network(cidr) for name, cidr in plan["subnets"].items()}
    expected = {f"{tier}-{zone}" for tier in needs["tiers"] for zone in needs["zones"]}
    for name in sorted(expected - set(subnets)):
        yield f"{name}: missing"
    for name in sorted(set(subnets) - expected):
        yield f"{name}: not in the requirements"

    for name, network in subnets.items():
        if not network.subnet_of(vpc):
            yield f"{name}: {network} is outside the VPC"
        for label, cidr in needs["in_use"].items():
            if network.overlaps(ipaddress.ip_network(cidr)):
                yield f"{name}: {network} overlaps the {label}"
        tier = needs["tiers"].get(name.rpartition("-")[0])
        usable = network.num_addresses - AWS_RESERVED
        if tier and usable < tier["addresses"]:
            yield f"{name}: {usable} usable addresses, needs {tier['addresses']}"
    for (a, first), (b, second) in combinations(subnets.items(), 2):
        if first.overlaps(second):
            yield f"{a} and {b} overlap"

    for tier in needs["tiers"]:
        members = [subnets[f"{tier}-{z}"] for z in needs["zones"] if f"{tier}-{z}" in subnets]
        if len(list(ipaddress.collapse_addresses(members))) != 1:
            yield f"{tier}: its subnets do not join into one block, so rules need two entries"
    used = sum(network.num_addresses for network in subnets.values())
    if used > vpc.num_addresses * needs["max_used"]:
        yield f"the plan uses {used} addresses, which leaves too little room to grow"

    allowed = {(r["from"], r["to"], r["port"]) for r in plan["rules"]}
    wanted = {(r["from"], r["to"], r["port"]) for r in needs["flows"]}
    for source, target, port in sorted(wanted - allowed, key=str):
        yield f"no rule for a required flow: {source} to {target} on {port}"
    for source, target, port in sorted(allowed - wanted, key=str):
        yield f"rule not justified by any flow: {source} to {target} on {port}"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python check_plan.py plan.json", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    needs_path = Path(__file__).parent / "assignment" / "requirements.json"
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
        found = list(problems(plan, json.loads(needs_path.read_text(encoding="utf-8"))))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for problem in found:
        print(f"- {problem}")
    print(f"{len(found)} problem(s) found.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
