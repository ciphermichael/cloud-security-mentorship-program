"""Test a password rotation, including what happens when it fails half way.

    python check_rotation.py rotate_naive.py

Your file must define rotate(store, database). It may call:

    store.get("AWSCURRENT")            a dict with user and password, or None
    store.get("AWSPENDING")            the version being prepared, or None
    store.put_pending(user, password)  save a version before it is used
    store.promote()                    make the pending version current
    store.random_password(exclude="")  a new random password
    database.set_password(user, password)
    database.can_sign_in(user, password)

The database has two users with the same rights: booking_a and booking_b.
Everything is simulated in memory. This models the rotation steps of AWS
Secrets Manager, not its API.
"""

from __future__ import annotations

import contextlib
import importlib.util
import secrets
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

FORBIDDEN = '/"@ '  # Amazon RDS refuses these in a master password
Secret = dict[str, str]


class SimulatedError(Exception):
    """A network or service failure caused by the test."""


class World:
    """The secret store and database, with a failure at one chosen call."""

    def __init__(self) -> None:
        self.calls = 0
        self.fail_at = 0
        self.lose_writes = False

    def call(self) -> None:
        self.calls += 1
        if self.calls == self.fail_at:
            raise SimulatedError


class Store:
    def __init__(self, world: World, current: Secret) -> None:
        self._world = world
        self._stages: dict[str, Secret | None] = {
            "AWSCURRENT": current,
            "AWSPENDING": None,
            "AWSPREVIOUS": None,
        }

    def get(self, stage: str) -> Secret | None:
        self._world.call()
        value = self._stages[stage]
        return dict(value) if value else None

    def put_pending(self, user: str, password: str) -> None:
        self._world.call()
        self._stages["AWSPENDING"] = {"user": user, "password": password}

    def promote(self) -> None:
        self._world.call()
        if self._stages["AWSPENDING"] is None:
            raise ValueError("there is no pending version to promote")
        self._stages["AWSPREVIOUS"] = self._stages["AWSCURRENT"]
        self._stages["AWSCURRENT"] = self._stages["AWSPENDING"]
        self._stages["AWSPENDING"] = None

    def random_password(self, exclude: str = "") -> str:
        # Always offer every forbidden character, so that a missing exclusion shows.
        return secrets.token_hex(16) + "".join(c for c in "#!" + FORBIDDEN if c not in exclude)


class Database:
    def __init__(self, world: World, users: dict[str, str]) -> None:
        self._world = world
        self._users = users

    def set_password(self, user: str, password: str) -> None:
        self._world.call()
        if user not in self._users:
            raise ValueError(f"unknown user {user}")
        if any(character in FORBIDDEN for character in password):
            raise ValueError("the password contains a character that the database refuses")
        if not self._world.lose_writes:
            self._users[user] = password

    def can_sign_in(self, user: str, password: str) -> bool:
        self._world.call()
        return secrets.compare_digest(self._users.get(user, ""), password)


Rotate = Callable[[Store, Database], Any]


def new_world() -> tuple[World, Store, Database, Secret]:
    world = World()
    first = {"user": "booking_a", "password": secrets.token_hex(16)}
    users = {"booking_a": first["password"], "booking_b": secrets.token_hex(16)}
    return world, Store(world, first), Database(world, users), first


def outage(store: Store, database: Database, cached: Secret) -> str:
    """Look at the system as two kinds of application would."""
    current = store.get("AWSCURRENT")
    if current is None or not database.can_sign_in(**current):
        return "a new application cannot sign in with the current secret"
    if not database.can_sign_in(**cached):
        return "a running application that cached the old secret is locked out"
    return ""


def check(rotate: Rotate) -> list[tuple[str, str]]:
    results = []
    world, store, database, old = new_world()
    try:
        rotate(store, database)
        steps = world.calls
        problem = outage(store, database, old)
        if not problem and store.get("AWSCURRENT") == old:
            problem = "the secret did not change"
    except Exception as error:
        steps, problem = world.calls, f"{type(error).__name__}: {error}"
    results.append(("a normal rotation causes no outage", problem))

    problem = ""
    for step in range(1, steps + 1):
        world, store, database, old = new_world()
        world.fail_at = step
        try:
            rotate(store, database)
        except SimulatedError:
            pass
        except Exception as error:
            problem = problem or f"failure at call {step}: {type(error).__name__}: {error}"
        world.fail_at = 0
        found = outage(store, database, old)
        problem = problem or (found and f"failure at call {step}: {found}")
    results.append(("a failure at any step causes no outage", problem))

    problem = ""
    for step in range(1, steps + 1):
        world, store, database, old = new_world()
        world.fail_at = step
        with contextlib.suppress(Exception):  # The case above reports this.
            rotate(store, database)
        world.fail_at = 0
        try:
            if store.get("AWSCURRENT") == old:
                rotate(store, database)
            found = outage(store, database, old)
            if not found and store.get("AWSCURRENT") == old:
                found = "the secret did not change"
        except Exception as error:
            found = f"{type(error).__name__}: {error}"
        problem = problem or (found and f"after a failure at call {step}: {found}")
    results.append(("running it again finishes the work", problem))

    world, store, database, old = new_world()
    world.lose_writes = True
    with contextlib.suppress(Exception):  # Stopping is the right answer here.
        rotate(store, database)
    results.append(
        ("a password that does not work is never promoted", outage(store, database, old))
    )

    world, store, database, _ = new_world()
    try:
        users = []
        for _ in range(3):
            before = store.get("AWSCURRENT") or {}
            rotate(store, database)
            users.append((store.get("AWSCURRENT") or {}).get("user"))
            found = outage(store, database, before)
            if found:
                raise ValueError(found)
        problem = "" if users[0] != users[1] else "the two users do not take turns"
    except Exception as error:
        problem = f"{type(error).__name__}: {error}"
    results.append(("three rotations in a row work", problem))
    return results


def load(path: Path) -> Rotate:
    spec = importlib.util.spec_from_file_location("learner_rotation", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rotate: Rotate = module.rotate
    return rotate


def main() -> int:
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        print("usage: python check_rotation.py FILE.py", file=sys.stderr)
        return 2
    results = check(load(Path(sys.argv[1])))
    for name, problem in results:
        print(f"{'FAIL' if problem else 'ok  '} {name}")
        if problem:
            print(f"       {problem}")
    failed = sum(bool(problem) for _, problem in results)
    print(f"{len(results) - failed} of {len(results)} checks pass.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
