"""A small pretend cloud account for practising incident response.

Nothing here contacts AWS. The method names are close to the real API, and a call
can be made to fail, so that you can see what your playbook does on a bad day.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

QUARANTINE_GROUP = "sg-quarantine"
CHANGES = {
    "create_snapshot", "tag", "untag", "set_security_groups", "set_access_key_status",
    "put_user_policy", "delete_user_policy",
}  # fmt: skip


class Refused(Exception):  # noqa: N818
    """The playbook decided not to act. Nothing was changed after this decision."""


class CloudError(Exception):
    """A call to the cloud failed."""


class Cloud:
    def __init__(self, state: dict[str, Any], fail_at: int | None = None) -> None:
        self.state = copy.deepcopy(state)
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.fail_at = fail_at

    def _call(self, name: str, *arguments: Any) -> None:
        if name in CHANGES:
            changes = sum(call in CHANGES for call, _ in self.calls)
            self.calls.append((name, arguments))
            if self.fail_at == changes:
                raise CloudError(f"{name} failed: the service is unavailable")
        else:
            self.calls.append((name, arguments))

    def _find(self, kind: str, name: str) -> dict[str, Any]:
        try:
            return self.state[kind][name]
        except KeyError:
            raise CloudError(f"{name} does not exist") from None

    # Reading

    def account(self) -> str:
        return self.state["account"]

    def describe_instance(self, instance: str) -> dict[str, Any]:
        self._call("describe_instance", instance)
        return copy.deepcopy(self._find("instances", instance))

    def snapshot_state(self, snapshot: str) -> str:
        self._call("snapshot_state", snapshot)
        return self._find("snapshots", snapshot)["state"]

    def describe_user(self, user: str) -> dict[str, Any]:
        self._call("describe_user", user)
        return copy.deepcopy(self._find("users", user))

    # Changing

    def create_snapshot(self, volume: str, description: str) -> str:
        self._call("create_snapshot", volume, description)
        self._find("volumes", volume)
        name = f"snap-{len(self.state['snapshots']) + 1:03d}"
        self.state["snapshots"][name] = {
            "volume": volume, "description": description,
            "state": self.state["volumes"][volume].get("snapshot_result", "pending"),
        }  # fmt: skip
        return name

    def tag(self, kind: str, name: str, key: str, value: str) -> None:
        self._call("tag", kind, name, key, value)
        self._find(kind, name)["tags"][key] = value

    def untag(self, kind: str, name: str, key: str) -> None:
        self._call("untag", kind, name, key)
        self._find(kind, name)["tags"].pop(key, None)

    def set_security_groups(self, instance: str, groups: list[str]) -> None:
        self._call("set_security_groups", instance, groups)
        if not groups:
            raise CloudError("an instance needs at least one security group")
        self._find("instances", instance)["security_groups"] = list(groups)

    def set_access_key_status(self, user: str, key: str, status: str) -> None:
        self._call("set_access_key_status", user, key, status)
        if status not in ("Active", "Inactive"):
            raise CloudError("the status is Active or Inactive")
        keys = self._find("users", user)["access_keys"]
        if key not in keys:
            raise CloudError(f"{key} does not exist")
        keys[key] = status

    def put_user_policy(self, user: str, name: str, policy: dict[str, Any]) -> None:
        self._call("put_user_policy", user, name, policy)
        self._find("users", user)["inline_policies"][name] = copy.deepcopy(policy)

    def delete_user_policy(self, user: str, name: str) -> None:
        self._call("delete_user_policy", user, name)
        if self._find("users", user)["inline_policies"].pop(name, None) is None:
            raise CloudError(f"the policy {name} does not exist")


class Audit:
    """A list of what was decided and done. In real life, send it to the log archive."""

    def __init__(self, request: dict[str, Any]) -> None:
        self.request = request
        self.entries: list[dict[str, Any]] = []

    def write(self, action: str, resource: str, status: str, **details: Any) -> None:
        approval = self.request.get("approval") or {}
        entry = {
            "time": self.request["now"], "incident": self.request["incident"],
            "requested_by": self.request["requested_by"], "approved_by": approval.get("approver"),
            "action": action, "resource": resource, "status": status, **details,
        }  # fmt: skip
        self.entries.append(json.loads(json.dumps(entry)))

    @contextmanager
    def step(self, action: str, resource: str, **details: Any) -> Iterator[None]:
        """Record a change before it starts, and whether it worked."""
        self.write(action, resource, "started", **details)
        try:
            yield
        except Exception as error:
            self.write(action, resource, "failed", error=str(error))
            raise
        self.write(action, resource, "done")
