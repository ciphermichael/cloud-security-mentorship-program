"""The checkers must reject wrong work, and the starting files must be wrong."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LABS = Path(__file__).resolve().parents[1]
ORG = LABS / "week-04-cloud-models"


def run(script, *arguments, cwd=None):
    return subprocess.run(  # noqa: S603
        [sys.executable, str(LABS / script), *map(str, arguments)],
        cwd=cwd or (LABS / script).parent, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("script", "argument", "last_line"),
    [
        ("week-02-networking/check_plan.py", "assignment/plan.json", "9 problem(s) found."),
        ("week-04-cloud-models/check_matrix.py", "matrix.csv", "0 of 21 are correct."),
        ("week-04-cloud-models/check_org.py", "harbourline", "10 problem(s) found."),
        ("week-04-cloud-models/check_org.py", "assignment", "17 problem(s) found."),
        ("week-06-segmentation/reach.py", "booking", "4 of 12 connections are correct."),
        ("week-06-segmentation/reach.py", "assignment", "6 of 18 connections are correct."),
        ("week-07-data-protection/access.py", "storage", "4 of 10 decisions are correct."),
        ("week-07-data-protection/access.py", "assignment", "6 of 15 decisions are correct."),
        ("week-07-data-protection/check_rotation.py", "rotate_naive.py", "0 of 5 checks pass."),
        ("week-09-monitoring/check_coverage.py", "coverage.csv", "0 of 12 are correct."),
        ("week-09-monitoring/match.py", ".", "12 of 18 decisions are correct."),
        ("week-09-monitoring/match.py", "assignment", "12 of 19 decisions are correct."),
        ("week-10-siem/test_rules.py", ".", "0 of 3 rules are ready."),
        ("week-10-siem/test_rules.py", "assignment", "0 of 3 rules are ready."),
        ("week-11-hunting/hunt.py", ".", "1 of 6 hunts are complete."),
        ("week-11-hunting/hunt.py", "assignment", "0 of 4 hunts are complete."),
    ],
)
def test_starting_files_have_the_published_faults(script, argument, last_line):
    result = run(script, argument)
    assert result.returncode == 1, result.stderr
    assert result.stdout.splitlines()[-1] == last_line


def test_make_lab_never_deletes_a_folder_it_did_not_create(tmp_path):
    (tmp_path / "practice").mkdir()
    mine = tmp_path / "practice" / "my-notes.txt"
    mine.write_text("keep me", encoding="utf-8")
    result = run("week-01-linux/make_lab.py", "--force", cwd=tmp_path)
    assert result.returncode == 2
    assert mine.read_text(encoding="utf-8") == "keep me"


def test_audit_checker_rejects_a_script_that_reports_nothing(tmp_path):
    script = tmp_path / "audit.sh"
    script.write_text("exit 0\n", encoding="utf-8")
    result = run("week-01-linux/check_audit.py", script)
    assert result.returncode == 1
    assert "FAIL file it cannot read" in result.stdout


def test_acceptance_rejects_a_tool_that_prints_the_notes(tmp_path):
    tool = tmp_path / "keycheck.py"
    tool.write_text("import sys\nprint(open(sys.argv[1]).read())\n", encoding="utf-8")
    result = run("week-03-python/assignment/acceptance.py", tool)
    assert result.returncode == 1
    assert "FAIL notes stay private: the note column was printed" in result.stdout
    assert "0 of 10 checks pass." in result.stdout


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda n: n.append(dict(n[-1])), "two entries have the same name"),
        (lambda n: n[-1].update(parent="nowhere"), "does not exist"),
        (lambda n: n[2].update(parent="workloads"), "form a loop"),
        (lambda n: n[-1].update(parent="harbourline-main"), "an account cannot be a parent"),
        (lambda n: n[-1].pop("purpose"), "a field is missing: 'purpose'"),
        (lambda n: n[-1].update(kind="acount"), "unknown kind"),
        (lambda n: n.pop(0), "exactly one root"),
    ],
)
def test_a_design_that_makes_no_sense_is_an_error(tmp_path, change, message):
    folder = tmp_path / "design"
    shutil.copytree(ORG / "harbourline", folder)
    nodes = json.loads((folder / "design.json").read_text(encoding="utf-8"))
    change(nodes)
    (folder / "design.json").write_text(json.dumps(nodes), encoding="utf-8")
    result = run("week-04-cloud-models/check_org.py", folder)
    assert result.returncode == 2
    assert message in result.stderr
    assert "Traceback" not in result.stderr


def test_a_plan_that_is_not_json_is_an_error(tmp_path):
    plan = tmp_path / "plan.json"
    plan.write_text("{", encoding="utf-8")
    assert run("week-02-networking/check_plan.py", plan).returncode == 2


@pytest.mark.parametrize(
    ("script", "folder", "file"),
    [
        ("week-06-segmentation/reach.py", "week-06-segmentation/booking", "network.json"),
        ("week-07-data-protection/access.py", "week-07-data-protection/storage", "key-policy.json"),
    ],
)
@pytest.mark.parametrize("content", ["{", "[]", "{}"])
def test_a_broken_design_is_an_error_not_a_result(tmp_path, script, folder, file, content):
    shutil.copytree(LABS / folder, tmp_path / "design")
    (tmp_path / "design" / file).write_text(content, encoding="utf-8")
    result = run(script, tmp_path / "design")
    assert result.returncode == 2, result.stdout
    assert "Traceback" not in result.stderr


def test_priority_reports_the_rule_that_decides():
    result = run(
        "week-06-segmentation/priority.py",
        "data/azure-nsg.json",
        "--from",
        "nonsense",
        "--port",
        "22",
    )
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def plan_file(tmp_path, *changes, **fields):
    path = tmp_path / "plan.json"
    entries = [{"address": address, "change": {"actions": actions}} for address, actions in changes]
    plan = {"errored": False, "complete": True, "resource_changes": entries, **fields}
    path.write_text(json.dumps(plan), encoding="utf-8")
    return path


GATE = "week-08-terraform-baseline/gate.py"


@pytest.mark.parametrize("actions", [["delete"], ["delete", "create"], ["create", "delete"]])
def test_gate_stops_every_kind_of_deletion(tmp_path, actions):
    plan = plan_file(tmp_path, ("aws_db_instance.records", actions), ("aws_vpc.main", ["update"]))
    assert run(GATE, plan).returncode == 1
    assert run(GATE, plan, "--approve", "aws_db_instance").returncode == 1
    assert run(GATE, plan, "--approve", "aws_db_instance.records").returncode == 0


def test_gate_approves_only_what_was_named(tmp_path):
    plan = plan_file(tmp_path, ("a.one", ["delete"]), ("a.two", ["delete"]))
    result = run(GATE, plan, "--approve", "a.one")
    assert result.returncode == 1
    assert "delete a.two: NEEDS APPROVAL" in result.stdout


@pytest.mark.parametrize("fields", [{"errored": True}, {"complete": False}])
def test_gate_refuses_a_plan_that_did_not_finish(tmp_path, fields):
    assert run(GATE, plan_file(tmp_path, **fields)).returncode == 2


@pytest.mark.parametrize(
    "content", ["{", "[]", "{}", '{"errored": false, "complete": true, "resource_changes": [{}]}']
)
def test_gate_refuses_a_file_that_is_not_a_plan(tmp_path, content):
    path = tmp_path / "plan.json"
    path.write_text(content, encoding="utf-8")
    result = run(GATE, path)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
