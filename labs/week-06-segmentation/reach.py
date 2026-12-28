"""Compare a network design with a list of expected connections.

    python reach.py booking

This is a teaching model of one AWS VPC. It covers routes, public addresses,
security groups and a gateway endpoint for S3. It does not cover network ACLs,
peering, load balancer listeners or DNS, and it cannot see a real network.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

Rule = dict[str, Any]


class DesignError(ValueError):
    """The design uses something this model does not support."""


def port_matches(rule: Rule, port: int) -> bool:
    text = str(rule["ports"])
    if text == "all":
        return True
    low, _, high = text.partition("-")
    return int(low) <= port <= int(high or low)


class Network:
    def __init__(self, design: dict[str, Any]) -> None:
        self.hosts = design["hosts"]
        self.subnets = design["subnets"]
        self.groups = design["security_groups"]
        for name, host in self.hosts.items():
            subnet = ipaddress.ip_network(self.subnets[host["subnet"]]["cidr"])
            if ipaddress.ip_address(host["address"]) not in subnet:
                raise DesignError(f"{name}: its address is not in its subnet")
            for group in host["security_groups"]:
                if group not in self.groups:
                    raise DesignError(f"{name}: unknown security group '{group}'")

    def _peer_matches(self, peer: str, other: str) -> bool:
        """Match a rule's source or destination with a host, an address or S3."""
        if peer in self.groups:
            return other in self.hosts and peer in self.hosts[other]["security_groups"]
        if peer == "s3":
            return other == "s3"
        try:
            network = ipaddress.ip_network(peer)
        except ValueError as error:
            raise DesignError(f"'{peer}' is not a range or a security group") from error
        if other == "s3":  # S3 has public addresses, even through a gateway endpoint.
            return network.prefixlen == 0 and network.version == 4
        address = self.hosts[other]["address"] if other in self.hosts else other
        return ipaddress.ip_address(address) in network

    def _allowed(self, host: str, direction: str, other: str, port: int) -> bool:
        side = "from" if direction == "inbound" else "to"
        return any(
            port_matches(rule, port) and self._peer_matches(rule[side], other)
            for group in self.hosts[host]["security_groups"]
            for rule in self.groups[group][direction]
        )

    def _internet_route(self, host: str, other: str) -> str | None:
        """How this host's subnet reaches the internet, if it does."""
        default = "::/0" if ":" in other else "0.0.0.0/0"
        return self.subnets[self.hosts[host]["subnet"]].get("routes", {}).get(default)

    def decide(self, source: str, target: str, port: int) -> tuple[str, str]:
        """Return the decision and the reason. Security groups are stateful."""
        if source in self.hosts:
            if not self._allowed(source, "outbound", target, port):
                return "deny", f"no outbound rule on {source}"
            if target in self.hosts:
                if not self._allowed(target, "inbound", source, port):
                    return "deny", f"no inbound rule on {target}"
                return "allow", "inside the network"
            routes = self.subnets[self.hosts[source]["subnet"]].get("routes", {})
            if target == "s3" and routes.get("s3") == "gateway-endpoint":
                return "allow", "through the endpoint"
            route = self._internet_route(source, target)
            public = self.hosts[source].get("public", False)
            if route == "nat" or (route == "internet-gateway" and public):
                return "allow", "through the internet path"
            return "deny", "no route"

        if target not in self.hosts:
            raise DesignError(f"unknown target '{target}'")
        if not self.hosts[target].get("public", False):
            return "deny", f"{target} has no public address"
        if self._internet_route(target, source) != "internet-gateway":
            return "deny", f"no internet route to {target}"
        if not self._allowed(target, "inbound", source, port):
            return "deny", f"no inbound rule on {target}"
        return "allow", "from the internet"


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a network design.")
    parser.add_argument("folder", type=Path, help="holds network.json and requests.json")
    folder = parser.parse_args().folder
    try:
        network = Network(json.loads((folder / "network.json").read_text(encoding="utf-8")))
        requests = json.loads((folder / "requests.json").read_text(encoding="utf-8"))
        results = [(r, *network.decide(r["from"], r["to"], r["port"])) for r in requests]
    except KeyError as error:
        print(f"error: missing or unknown name: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    correct = 0
    for request, decision, reason in results:
        good = decision == request["expected"] and request.get("path", reason) == reason
        correct += good
        flow = f"{request['from']} -> {request['to']}:{request['port']}"
        print(f"{'ok   ' if good else 'WRONG'} {request['id']:<3} {flow:<36} {decision}: {reason}")
    print(f"{correct} of {len(results)} connections are correct.")
    return 0 if correct == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
