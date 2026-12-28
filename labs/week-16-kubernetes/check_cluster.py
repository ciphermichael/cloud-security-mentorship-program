"""Ask the practice cluster who reaches what, and who may do what.

    python check_cluster.py checks.json

This uses only the cluster "week16" on your own computer. It runs short
commands inside the containers of the lab. For a nightly job, it starts one copy
and removes it again.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

CONTEXT = "kind-week16"
TRIES = 5  # A new network policy needs a moment before it works.


def kubectl(*arguments: str, text: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["kubectl", f"--context={CONTEXT}", *arguments],  # noqa: S607
        input=text, capture_output=True, text=True, timeout=180, check=False,
    )  # fmt: skip


def last_line(text: str) -> str:
    return (text.strip().splitlines() or ["no message"])[-1]


def output(*arguments: str) -> str:
    result = kubectl(*arguments)
    if result.returncode:
        raise RuntimeError(last_line(result.stderr))
    return result.stdout


def running(check: dict[str, Any]) -> str:
    """Has every deployment of the namespace started in its newest version?"""
    for name in output("get", "deployments", f"-n={check['namespace']}", "-o=name").split():
        result = kubectl("rollout", "status", name, f"-n={check['namespace']}", "--timeout=120s")
        if result.returncode:
            return f"{name} did not start"
    return ""


def reach(check: dict[str, Any]) -> str:
    """Does a container get a connection? The name also has to be found."""
    namespace, name = check["from"].split("/")
    command = ["/agnhost", "connect", check["to"], "--timeout=3s"]
    for attempt in range(TRIES):
        result = kubectl("exec", f"-n={namespace}", f"deploy/{name}", "--", *command)
        answer = last_line(result.stderr)
        if result.returncode and "command terminated with exit code" not in answer:
            raise RuntimeError(answer)  # The command did not run at all.
        if (result.returncode == 0) == check["expect"]:
            return ""
        time.sleep(attempt)
    return "no connection" if check["expect"] else "the connection works"


def job(check: dict[str, Any]) -> str:
    """Does a nightly job still do its work?"""
    namespace, name = check["job"].split("/")
    copy = f"check-{uuid.uuid4().hex[:8]}"
    output("create", "job", copy, f"-n={namespace}", f"--from=cronjob/{name}")
    try:
        done = kubectl("wait", f"job/{copy}", f"-n={namespace}", "--for=condition=complete",
                       "--timeout=60s")  # fmt: skip
        return "it did not finish in a minute" if done.returncode else ""
    finally:
        kubectl("delete", "job", copy, f"-n={namespace}", "--wait=false")


def may(check: dict[str, Any]) -> str:
    """May an account do this? Kubernetes answers without doing it."""
    namespace, name = check["account"].split("/")
    result = kubectl(
        "auth", "can-i", *check["do"].split(), f"-n={check['in']}",
        f"--as=system:serviceaccount:{namespace}:{name}",
    )  # fmt: skip
    answer = (result.stdout.strip().splitlines() or [""])[-1].split(" ")[0]
    if answer not in ("yes", "no"):
        raise RuntimeError(last_line(result.stderr))
    if (answer == "yes") == check["expect"]:
        return ""
    return "it may not" if check["expect"] else "it may"


def no_token(check: dict[str, Any]) -> str:
    """Do the containers hold a key for the Kubernetes API?"""
    pods = json.loads(output("get", "pods", f"-n={check['namespace']}", "-o=json"))["items"]
    holders = {
        pod["metadata"]["labels"].get("app", pod["metadata"]["name"])
        for pod in pods
        if "deletionTimestamp" not in pod["metadata"]
        for volume in pod["spec"].get("volumes", [])
        for source in volume.get("projected", {}).get("sources", [])
        if "serviceAccountToken" in source
    }
    return f"a token is in: {', '.join(sorted(holders))}" if holders else ""


def refuses_privileged(check: dict[str, Any]) -> str:
    """Would the namespace accept a container that owns the server?"""
    pod = {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "privileged", "namespace": check["namespace"]},
        "spec": {"containers": [{
            "name": "x", "image": "example.invalid/x", "securityContext": {"privileged": True},
        }]},
    }  # fmt: skip
    result = kubectl("create", "--dry-run=server", "--filename=-", text=json.dumps(pod))
    if result.returncode == 0:
        return "it is accepted"
    if "violates PodSecurity" in result.stderr:
        return ""
    raise RuntimeError(last_line(result.stderr))


KINDS: dict[str, Callable[[dict[str, Any]], str]] = {
    "running": running,
    "reach": reach,
    "job": job,
    "may": may,
    "no-token": no_token,
    "refuses-privileged": refuses_privileged,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the practice cluster.")
    parser.add_argument("checks", type=Path, help="for example checks.json")
    options = parser.parse_args()
    passed = 0
    try:
        checks = json.loads(options.checks.read_text(encoding="utf-8"))
        for check in checks:
            problem = KINDS[check["kind"]](check)
            passed += not problem
            print(f"{'FAIL' if problem else 'ok  '} {check['name']}{problem and ': ' + problem}")
    except KeyError as error:
        print(f"error: {error} is missing or unknown", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{passed} of {len(checks)} checks pass.")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
