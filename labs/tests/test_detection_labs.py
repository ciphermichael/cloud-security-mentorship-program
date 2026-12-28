"""The checkers of weeks 9 to 12 must notice missing evidence and missing safety rules."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LABS = Path(__file__).resolve().parents[1]
RESPONSE = LABS / "week-12-incident-response"
GUIDE = LABS.parent / "weeks/week-12-incident-response-and-safe-automation/lab-guide.md"


def run(script, *arguments):
    return subprocess.run(  # noqa: S603
        [sys.executable, str(LABS / script), *map(str, arguments)],
        cwd=(LABS / script).parent, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip


# Week 9


@pytest.mark.parametrize("content", ["{", "[]", '{"source": "aws.iam"}'])
def test_a_pattern_that_is_not_valid_never_passes(tmp_path, content):
    shutil.copytree(LABS / "week-09-monitoring/assignment", tmp_path / "work")
    for rule in (tmp_path / "work/rules").glob("*.json"):
        rule.write_text(content, encoding="utf-8")
    result = run("week-09-monitoring/match.py", tmp_path / "work")
    assert result.returncode != 0
    assert "Traceback" not in result.stderr


# Week 10


def test_a_rule_that_finds_nothing_is_not_ready(tmp_path):
    shutil.copytree(LABS / "week-10-siem", tmp_path / "work")
    for rule in (tmp_path / "work/rules").glob("*.kql"):
        text = rule.read_text(encoding="utf-8")
        rule.write_text(f"{text}\n| where 1 == 2\n", encoding="utf-8")
    result = run("week-10-siem/test_rules.py", tmp_path / "work")
    assert result.returncode == 1
    assert result.stdout.splitlines()[-1] == "0 of 3 rules are ready."


# Week 11


def hunt(tmp_path, **fields):
    """Run H1, the finished hunt, with other fields. Return its first line."""
    work = tmp_path / "work"
    shutil.copytree(LABS / "week-11-hunting", work)
    path = work / "hunts/h1.json"
    query = fields.pop("text", None)
    path.write_text(json.dumps(json.loads(path.read_text()) | fields), encoding="utf-8")
    if query:
        (work / "hunts/h1.kql").write_text(query, encoding="utf-8")
    result = run("week-11-hunting/hunt.py", work)
    assert "Traceback" not in result.stderr
    return next(line for line in result.stdout.splitlines() if " h1:" in line)


def test_a_finished_hunt_is_accepted(tmp_path):
    assert hunt(tmp_path).startswith("ok ")


def test_nothing_found_is_refused_when_the_logs_have_a_gap(tmp_path):
    line = hunt(
        tmp_path, result="nothing_found", sources=[{"table": "AWSCloudTrail"}],
        text="AWSCloudTrail | where EventName == 'NoSuchEvent'",
    )  # fmt: skip
    assert line.startswith("FAIL")
    assert "gaps" in line


def test_found_rows_cannot_be_reported_as_nothing(tmp_path):
    assert hunt(tmp_path, result="nothing_found").startswith("FAIL")


def test_a_retired_technique_is_refused(tmp_path):
    assert "is retired" in hunt(tmp_path, technique="T1562.008")


# Week 12


def published_playbook():
    text = GUIDE.read_text(encoding="utf-8")
    return re.search(r"<!-- file: respond.py -->\s+```python\n(.*?)```", text, re.S).group(1)


def failed_checks(tmp_path, code):
    path = tmp_path / "playbook.py"
    path.write_text(code, encoding="utf-8")
    result = run("week-12-incident-response/check_playbook.py", "server", path)
    assert result.returncode in (0, 1), result.stderr
    lines = [line for line in result.stdout.splitlines() if line.startswith("FAIL")]
    return [line[5:].split(":")[0] for line in lines]


def test_the_published_playbook_passes(tmp_path):
    assert failed_checks(tmp_path, published_playbook()) == []


@pytest.mark.parametrize(
    ("old", "new", "check"),
    [
        ("    if not apply:\n        return", "    if False:\n        return", "does nothing"),
        ('if cloud.account() not in request["scope"]["accounts"]', "if False", "stays inside"),
        ('elif request["scope"]["protected_tag"] in server["tags"]', "elif False", "stays inside"),
        (
            "if not approval:\n",
            "if not approval:\n        return\n    if False:\n",
            "needs a valid",
        ),
        ('elif approval["incident"] != request["incident"]', "elif False", "needs a valid"),
        ('elif approval["instance"] != request["instance"]', "elif False", "needs a valid"),
        ('elif approval["approver"] == request["requested_by"]', "elif False", "needs a valid"),
        ('elif datetime.fromisoformat(approval["expires"]) <=', "elif None is", "needs a valid"),
        ('if cloud.snapshot_state(snapshot) == "error"', "if False", "saves evidence"),
        ('in server["volumes"]:', 'in server["volumes"][:1]:', "saves evidence"),
        ('with audit.step("isolate", name):', "if True:", "writes an audit"),
        ('if SAVED not in server["tags"]:', "if True:", "can run twice"),
        ("json.loads(saved))", '["sg-default"])', "can go back"),
        ("[QUARANTINE_GROUP])\n", "server['security_groups'])\n", "contains only"),
    ],
)
def test_a_playbook_without_one_safety_rule_fails(tmp_path, old, new, check):
    code = published_playbook()
    assert old in code
    failures = failed_checks(tmp_path, code.replace(old, new))
    assert any(name.startswith(check) for name in failures), failures


def test_a_rollback_without_approval_fails(tmp_path):
    before, after = published_playbook().split("def rollback(")
    code = before + "def rollback(" + after.replace("    check_approval(request, audit)\n", "")
    assert "needs a valid approval" in failed_checks(tmp_path, code)


@pytest.mark.parametrize("code", ["def respond(", "x = 1\n", "import no_such_module\n"])
def test_a_playbook_that_cannot_be_read_is_an_error(tmp_path, code):
    path = tmp_path / "playbook.py"
    path.write_text(code, encoding="utf-8")
    for tool in ("check_playbook.py", "drill.py"):
        result = run(f"week-12-incident-response/{tool}", "server", path)
        assert result.returncode == 2
        assert "Traceback" not in result.stderr


def test_the_drill_changes_nothing_without_apply(tmp_path):
    path = tmp_path / "playbook.py"
    path.write_text(published_playbook(), encoding="utf-8")
    result = run("week-12-incident-response/drill.py", "server", path)
    account = json.loads(result.stdout.split("-- the account now\n")[1])
    state = json.loads((RESPONSE / "server.json").read_text(encoding="utf-8"))["state"]
    assert account == state["instances"]["i-0prod"]
