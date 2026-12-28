"""Check the design of a cloud organisation against its requirements.

    python check_org.py harbourline
    python check_org.py assignment
    python check_org.py harbourline --show ACCOUNT

Each folder holds requirements.json and design.json. This checks a design on
paper. It does not contact a cloud account.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

Node = dict[str, Any]
SINGLE = ("management", "logs", "security")


class DesignError(Exception):
    """The files cannot be used."""


class Design:
    def __init__(self, nodes: list[Node]) -> None:
        self.nodes = {node["name"]: node for node in nodes}
        if len(self.nodes) != len(nodes):
            raise DesignError("two entries have the same name")
        roots = [node["name"] for node in nodes if node["kind"] == "root"]
        if len(roots) != 1:
            raise DesignError(f"the design needs exactly one root, not {len(roots)}")
        for node in nodes:
            if node["kind"] not in {"root", "group", "account"}:
                raise DesignError(f"{node['name']}: unknown kind '{node['kind']}'")
            self.path(node["name"])
        self.accounts = [node for node in nodes if node["kind"] == "account"]

    def path(self, name: str) -> list[Node]:
        """The entries from the root down to this one."""
        found: list[Node] = []
        current: str | None = name
        while current is not None:
            node = self.nodes.get(current)
            if node is None:
                raise DesignError(f"'{current}' is named as a parent but does not exist")
            if node in found:
                raise DesignError(f"{name}: its parents form a loop")
            if found and node["kind"] == "account":
                raise DesignError(f"{found[-1]['name']}: an account cannot be a parent")
            found.append(node)
            current = None if node["kind"] == "root" else node["parent"]
        return found[::-1]

    def guardrails(self, account: Node) -> dict[str, str]:
        """Each guardrail that limits the account, and where it is attached."""
        if account["purpose"] == "management":
            return {}  # Service control policies do not limit the management account.
        return {
            rule: node["name"]
            for node in self.path(account["name"])
            for rule in node.get("guardrails", [])
        }


def problems(design: Design, needs: dict[str, Any]) -> Iterator[str]:
    purposes = Counter(account["purpose"] for account in design.accounts)
    for purpose in SINGLE:
        if purposes[purpose] != 1:
            yield f"needs exactly one account for {purpose}, and has {purposes[purpose]}"

    homes: dict[tuple[str, str], list[str]] = {}
    for account in design.accounts:
        name = account["name"]
        workloads = account.get("workloads", [])
        for workload in workloads:
            home = (workload, account.get("environment", "none"))
            homes.setdefault(home, []).append(name)
            if account["purpose"] != "workload":
                yield f"{name}: a {account['purpose']} account must not run '{workload}'"
            if needs["workloads"].get(workload, {}).get("isolated") and len(workloads) > 1:
                yield f"{name}: '{workload}' must not share an account"
        if not account.get("owner"):
            yield f"{name}: has no owner"
        if not account.get("budget"):
            yield f"{name}: has no budget"
        path = design.path(name)
        if account["purpose"] != "management":
            if len(path) == 2:
                yield f"{name}: is directly under the root, so it has no group for its rules"
            kind = account.get("environment", account["purpose"])
            wanted = {*needs["guardrails"]["all"], *needs["guardrails"].get(kind, [])}
            for rule in sorted(wanted - set(design.guardrails(account))):
                yield f"{name}: is not limited by '{rule}'"
        if len(path) - 2 > needs["max_group_depth"]:
            yield f"{name}: is {len(path) - 2} groups deep, more than {needs['max_group_depth']}"

    wanted_homes = {(w, e) for w, need in needs["workloads"].items() for e in need["environments"]}
    for workload, environment in sorted(wanted_homes - set(homes)):
        yield f"'{workload}' has no {environment} account"
    for workload, environment in sorted(set(homes) - wanted_homes):
        yield f"'{workload}' in {environment} is not in the requirements"
    for (workload, environment), names in sorted(homes.items()):
        if len(names) > 1:
            yield f"'{workload}' in {environment} is in several accounts: {', '.join(names)}"


def show(design: Design, name: str) -> None:
    account = design.nodes.get(name)
    if account is None or account["kind"] != "account":
        raise DesignError(f"there is no account named '{name}'")
    print(" > ".join(node["name"] for node in design.path(name)))
    rules = design.guardrails(account)
    for rule, source in rules.items():
        print(f"  {rule}, from {source}")
    if not rules:
        print("  no guardrail limits this account")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the design of a cloud organisation.")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--show", metavar="ACCOUNT", help="show what limits one account")
    options = parser.parse_args()
    try:
        needs = json.loads((options.folder / "requirements.json").read_text(encoding="utf-8"))
        nodes = json.loads((options.folder / "design.json").read_text(encoding="utf-8"))
        design = Design(nodes)
        if options.show:
            show(design, options.show)
            return 0
        found = list(problems(design, needs))
    except KeyError as error:
        print(f"error: a field is missing: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError, DesignError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for problem in found:
        print(f"- {problem}")
    print(f"{len(found)} problem(s) found.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
