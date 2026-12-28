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
