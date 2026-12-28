"""Find the rule that decides a connection, for Azure or Google Cloud.

    python priority.py data/azure-nsg.json --from 203.0.113.9 --port 22

Both providers use the matching rule with the lowest priority number. If two
rules have the same number, Google Cloud prefers the deny. Azure does not allow
two rules with the same number and direction. This model covers inbound TCP.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any


def in_source(source: str, address: ipaddress.IPv4Address, network: str) -> bool:
    inside = address in ipaddress.ip_network(network)
    if source == "VirtualNetwork":
        return inside
    if source == "Internet":
        return not inside
    if source == "AzureLoadBalancer":
        return str(address) == "168.63.129.16"
    return address in ipaddress.ip_network(source)


def decide(data: dict[str, Any], address: ipaddress.IPv4Address, port: int) -> dict[str, Any]:
    order = sorted(data["rules"], key=lambda r: (r["priority"], r["action"] != "deny"))
    for rule in order:
        low, _, high = str(rule["ports"]).partition("-")
        port_ok = rule["ports"] == "all" or int(low) <= port <= int(high or low)
        if port_ok and in_source(rule["source"], address, data["network"]):
            return rule
    raise ValueError("no rule matches, so the file has no default rule")


def main() -> int:
    parser = argparse.ArgumentParser(description="Find the rule that decides a connection.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--from", dest="address", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--port", type=int, required=True)
    options = parser.parse_args()
    try:
        data = json.loads(options.file.read_text(encoding="utf-8"))
        rule = decide(data, options.address, options.port)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{rule['action']} by {rule['name']} (priority {rule['priority']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
