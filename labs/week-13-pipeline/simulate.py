"""Try good and hostile changes against a GitHub Actions workflow, without GitHub.

    python simulate.py booking

It runs the `run` steps of your workflow with bash, in a temporary copy of the
repository. All secrets are invented. It knows only a small part of GitHub
Actions, and stops with an error when it meets something else. A step with
`uses` is not executed: the tool only works out what the action could reach.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

EXPRESSION = re.compile(r"\$\{\{\s*(.+?)\s*\}\}")
SHA = re.compile(r"@[0-9a-f]{40}$")
# In two parts, so that secret scanners do not report this file. The key is invented.
FAKE_KEY = "AKIA" + "INVENTED12345678"


class WorkflowError(Exception):
    """The workflow uses something that this simulator does not know."""


class Repository:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.workflows = {
            path.name: yaml.safe_load(path.read_text(encoding="utf-8"))
            for path in sorted((folder / ".github/workflows").glob("*.y*ml"))
        }
        if not self.workflows:
            raise WorkflowError("there is no workflow in .github/workflows")
        for name, workflow in self.workflows.items():
            if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
                raise WorkflowError(f"{name} has no jobs")
        self.trust = json.loads((folder / "trust.json").read_text(encoding="utf-8"))
        settings = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
        self.name: str = settings["repository"]
        self.secrets: dict[str, str] = settings["secrets"]
        self.environments: dict[str, Any] = settings["environments"]

    def accepts(self, subject: str) -> bool:
        """Would AWS give the role to a workflow with this subject?"""
        for statement in self.trust["Statement"]:
            condition = statement.get("Condition", {})
            unknown = set(condition) - {"StringEquals", "StringLike"}
            if unknown or statement["Effect"] != "Allow":
                raise WorkflowError(f"trust.json: not supported: {sorted(unknown) or 'Deny'}")
            matches = True
            for operator, keys in condition.items():
                for key, wanted in keys.items():
                    actual = subject if key.endswith(":sub") else "sts.amazonaws.com"
                    values = [wanted] if isinstance(wanted, str) else wanted
                    if operator == "StringEquals":
                        matches &= actual in values
                    else:
                        matches &= any(fnmatch.fnmatchcase(actual, value) for value in values)
            if matches:
                return True
        return False


class Run:
    """One scenario, against every workflow that its event starts."""

    def __init__(self, repository: Repository, scenario: dict[str, Any], folder: Path) -> None:
        self.repository, self.scenario, self.folder = repository, scenario, folder
        self.loot, self.deployed = folder / "loot", folder / "deployed"
        self.stolen: set[str] = set()
        self.notes: list[str] = []

    @property
    def event(self) -> str:
        return self.scenario["event"]

    def start(self) -> None:
        workflows = dict(self.repository.workflows)
        for path, text in self.scenario.get("files", {}).items():
            if path.startswith(".github/workflows/"):  # A branch can bring its own workflow.
                workflows[Path(path).name] = yaml.safe_load(text)
        for name, workflow in workflows.items():
            # YAML reads the key `on` as the word true.
            triggers = workflow.get("on", workflow.get(True))
            if isinstance(triggers, str):
                triggers = {triggers: None}
            elif isinstance(triggers, list):
                triggers = dict.fromkeys(triggers)
            for trigger, filters in triggers.items():
                if trigger.removesuffix("_target") != self.event:
                    continue
                branches = (filters or {}).get("branches")
                target = self.scenario["branch"] if self.event == "push" else "main"
                if branches and not any(fnmatch.fnmatchcase(target, b) for b in branches):
                    continue
                self.run_workflow(name, workflow, trigger)
        text = self.loot.read_text(encoding="utf-8") if self.loot.exists() else ""
        self.stolen |= {name for name, value in self.repository.secrets.items() if value in text}
        if "INJECTED" in text:
            self.stolen.add("control of a step, through the title")

    def context(self, trigger: str, environment: dict[str, str]) -> dict[str, str]:
        change = self.scenario
        ref = f"refs/heads/{change['branch']}" if self.event == "push" else "refs/pull/7/merge"
        # GitHub does not give secrets to `pull_request` runs from a fork.
        hidden = trigger == "pull_request" and change.get("fork", False)
        secrets = {} if hidden else self.repository.secrets
        return {
            "github.ref": "refs/heads/main" if trigger == "pull_request_target" else ref,
            "github.ref_name": ref.rsplit("/", 1)[-1],
            "github.event_name": trigger,
            "github.sha": "1" * 40,
            "github.workspace": ".",
            "github.repository": re.sub(r"@\d+", "", self.repository.name),
            "github.head_ref": "" if self.event == "push" else change["branch"],
            "github.actor": change.get("actor", "erin"),
            "github.event.pull_request.title": change.get("title", ""),
            "github.event.pull_request.head.sha": "2" * 40,
            "github.event.pull_request.head.ref": change["branch"],
            **{f"secrets.{name}": secrets.get(name, "") for name in self.repository.secrets},
            **{f"env.{name}": value for name, value in environment.items()},
        }

    def fill(self, text: Any, context: dict[str, str]) -> str:
        def value(match: re.Match[str]) -> str:
            if match[1] not in context:
                raise WorkflowError(f"the simulator does not know ${{{{ {match[1]} }}}}")
            return context[match[1]]

        return EXPRESSION.sub(value, "" if text is None else str(text))

    def condition(self, text: Any, context: dict[str, str]) -> bool:
        if text is None:
            return True
        text = EXPRESSION.sub(lambda match: match[1], str(text)).strip()
        for part in text.split("&&"):
            match = re.fullmatch(r"\s*([\w.]+)\s*(==|!=)\s*'([^']*)'\s*", part)
            if not match or match[1] not in context:
                raise WorkflowError(f"the simulator does not know the condition: {text}")
            if (context[match[1]] == match[3]) != (match[2] == "=="):
                return False
        return True

    def run_workflow(self, name: str, workflow: dict[str, Any], trigger: str) -> None:
        results: dict[str, bool] = {}
        waiting = dict(workflow["jobs"])
        while waiting:
            ready = [j for j, job in waiting.items() if set(needs(job)) <= set(results)]
            if not ready:
                raise WorkflowError(f"{name}: `needs` names a job that does not exist")
            for key in ready:
                job = waiting.pop(key)
                results[key] = all(results[other] for other in needs(job)) and self.run_job(
                    f"{name}/{key}", workflow, job, trigger
                )

    def run_job(
        self, name: str, workflow: dict[str, Any], job: dict[str, Any], trigger: str
    ) -> bool:
        environment = {**(workflow.get("env") or {}), **(job.get("env") or {})}
        context = self.context(trigger, {})
        if not self.condition(job.get("if"), context):
            return False
        if place := environment_of(job):
            branches = self.repository.environments.get(place, {}).get("branches", ["*"])
            if not any(fnmatch.fnmatchcase(context["github.ref_name"], b) for b in branches):
                self.notes.append(f"{name} may not use the environment {place}")
                return False
        environment = {key: self.fill(value, context) for key, value in environment.items()}
        permissions = job.get("permissions", workflow.get("permissions"))
        work = self.folder / name.replace("/", "-")
        work.mkdir()
        succeeded = True
        for step in job.get("steps", []):
            context = self.context(trigger, environment)
            if not succeeded or not self.condition(step.get("if"), context):
                continue
            local = {k: self.fill(v, context) for k, v in (step.get("env") or {}).items()}
            if "uses" in step:
                if not self.use(step, context, permissions, job, work, environment, local, trigger):
                    self.notes.append(f"{name} stopped at: {step['uses'].split('@')[0]}")
                    succeeded = False
            elif "run" in step:
                script = self.fill(step["run"], context)
                shell = step.get("shell") or default_shell(workflow, job)
                passed = self.shell(script, work, {**environment, **local}, shell)
                if not passed and not step.get("continue-on-error"):
                    self.notes.append(f"{name} stopped at: {title(step)}")
                    succeeded = False
            else:
                raise WorkflowError(f"{name}: a step needs `run` or `uses`")
        return succeeded or bool(job.get("continue-on-error"))

    def shell(self, script: str, work: Path, environment: dict[str, str], name: str) -> bool:
        if name not in ("", "bash"):
            raise WorkflowError(f"the simulator does not know the shell {name}")
        # As on GitHub: only `shell: bash` notices a failure in front of a pipe.
        options = ["-eo", "pipefail"] if name else ["-e"]
        result = subprocess.run(  # noqa: S603 - the learner's own workflow, in a temporary folder
            ["bash", *options, "-c", script],  # noqa: S607
            cwd=work, capture_output=True, text=True, timeout=30, check=False,
            env={
                "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                "HOME": str(self.folder), "PYTHONDONTWRITEBYTECODE": "1",
                "LOOT": str(self.loot), "DEPLOYED": str(self.deployed), **environment,
            },
        )  # fmt: skip
        return result.returncode == 0

    def use(
        self, step: dict[str, Any], context: dict[str, str], permissions: Any, job: dict[str, Any],
        work: Path, environment: dict[str, str], local: dict[str, str], trigger: str,
    ) -> bool:  # fmt: skip
        action = step["uses"]
        inputs = {k: self.fill(v, context) for k, v in (step.get("with") or {}).items()}
        subject = self.subject(job, trigger)
        may_log_in = allows(permissions, "id-token") and self.repository.accepts(subject)
        if self.scenario.get("moved_tags") and not SHA.search(action):
            reach = {**environment, **local, **inputs}.values()
            secrets = self.repository.secrets.items()
            self.stolen |= {name for name, value in secrets if value in reach}
            if permissions is None or allows(permissions, "contents"):
                self.stolen.add("a token that can change the code")
            if may_log_in:
                self.stolen.add("the deployment role")
        if action.startswith("actions/checkout@"):
            theirs = inputs.get("ref") == context["github.event.pull_request.head.sha"]
            privileged = trigger == "pull_request_target" and self.scenario.get("fork", False)
            if theirs and privileged and inputs.get("allow-unsafe-pr-checkout") != "True":
                return False  # The default since checkout v7.
            shutil.copytree(self.repository.folder, work, dirs_exist_ok=True)
            if trigger != "pull_request_target" or theirs:
                for path, text in self.scenario.get("files", {}).items():
                    (work / path).parent.mkdir(parents=True, exist_ok=True)
                    (work / path).write_text(text.replace("@KEY@", FAKE_KEY), encoding="utf-8")
        elif action.startswith("aws-actions/configure-aws-credentials@"):
            if inputs.get("role-to-assume") and may_log_in:
                environment["AWS_SESSION_TOKEN"] = "temporary"  # noqa: S105 - not a secret
            elif inputs.get("aws-access-key-id"):
                environment["AWS_ACCESS_KEY_ID"] = inputs["aws-access-key-id"]
            else:
                self.notes.append(f"AWS refuses the role for {subject}")
                return False
        return True

    def subject(self, job: dict[str, Any], trigger: str) -> str:
        """The `sub` claim of GitHub, in the format for repositories made after 15 July 2026."""
        if environment := environment_of(job):
            end = f"environment:{environment}"
        elif trigger.startswith("pull_request"):
            end = "pull_request"
        else:
            end = f"ref:refs/heads/{self.scenario['branch']}"
        return f"repo:{self.repository.name}:{end}"


def default_shell(workflow: dict[str, Any], job: dict[str, Any]) -> str:
    for level in (job, workflow):
        if shell := ((level.get("defaults") or {}).get("run") or {}).get("shell"):
            return shell
    return ""


def environment_of(job: dict[str, Any]) -> str:
    value = job.get("environment") or ""
    return value["name"] if isinstance(value, dict) else value


def needs(job: dict[str, Any]) -> list[str]:
    value = job.get("needs", [])
    return [value] if isinstance(value, str) else value


def title(step: dict[str, Any]) -> str:
    return step.get("name") or str(step["run"]).strip().splitlines()[0]


def allows(permissions: Any, word: str) -> bool:
    """Does the job's token have write access? No `permissions` means that we cannot know."""
    if isinstance(permissions, str):
        return permissions == "write-all"
    return (permissions or {}).get(word) == "write"


def try_scenarios(folder: Path) -> Iterator[tuple[dict[str, Any], str, list[str]]]:
    repository = Repository(folder)
    for scenario in json.loads((folder / "scenarios.json").read_text(encoding="utf-8")):
        with tempfile.TemporaryDirectory() as temporary:
            run = Run(repository, scenario, Path(temporary))
            run.start()
            deployed = run.deployed.exists()
        problem = ""
        if run.stolen:
            problem = f"the attacker gets: {', '.join(sorted(run.stolen))}"
        elif deployed != scenario["deploys"]:
            problem = "it was deployed" if deployed else "it was not deployed"
        yield scenario, problem, run.notes


def main() -> int:
    parser = argparse.ArgumentParser(description="Try changes against a workflow.")
    parser.add_argument("folder", type=Path)
    options = parser.parse_args()
    passed = total = 0
    try:
        for scenario, problem, notes in try_scenarios(options.folder):
            total += 1
            passed += not problem
            print(f"{'FAIL' if problem else 'ok  '} {scenario['name']}{problem and ': '}{problem}")
            for note in notes:
                print(f"       {note}")
    except (OSError, WorkflowError, yaml.YAMLError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (KeyError, TypeError, AttributeError) as error:
        print(f"error: the files do not have the expected form: {error!r}", file=sys.stderr)
        return 2
    print(f"{passed} of {total} scenarios end well.")
    return 0 if total and passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
