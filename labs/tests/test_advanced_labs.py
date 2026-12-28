"""The checkers of weeks 17 to 20 must notice wrong work, and never praise a gap."""

import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LABS = Path(__file__).resolve().parents[1]
POSTURE = LABS / "week-17-posture"
ACCESS = LABS / "week-18-zero-trust"
MODEL = LABS / "week-19-threat-model"
CASE = LABS / "week-20-forensics"


def run(folder, *arguments):
    return subprocess.run(  # noqa: S603
        [sys.executable, *map(str, arguments)],
        cwd=folder, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip


def published(week, name):
    """The answer that the lab guide prints for one file."""
    guide = next(LABS.parent.glob(f"weeks/week-{week}-*/lab-guide.md")).read_text(encoding="utf-8")
    match = re.search(rf"<!-- file: {re.escape(name)} -->\s*```\w+\n(.*?)^```", guide, re.S | re.M)
    assert match, name
    return match[1]


@pytest.mark.parametrize(
    ("folder", "command", "last_line"),
    [
        (POSTURE, "check_assess.py assess.py", "2 of 14 checks pass."),
        (POSTURE, "check_mapping.py mapping.csv", "0 of 20 are correct."),
        (POSTURE, "check_pack.py assignment/pack-template.json", "0 of 9 parts are ready."),
        (ACCESS, "check_access.py access.py", "4 of 17 decisions are right."),
        (ACCESS, "check_broker.py broker.py", "1 of 12 checks pass."),
        (
            ACCESS,
            "check_detect.py detect.py signins",
            "5 of 5 attacks found, 7 false alarm(s).",
        ),
        (MODEL, "check_model.py booking/model.json", "3 of 10 checks pass."),
        (
            MODEL,
            "check_review.py booking/design.md booking/findings.csv",
            "The review is not ready.",
        ),
        (CASE, "check_collect.py collect.py", "1 of 11 checks pass."),
        (
            CASE,
            "check_timeline.py timeline.py live",
            "29 of 45 records have their true time.",
        ),
        (CASE, "check_statements.py statements.csv", "0 of 9 statements are ready."),
        (
            CASE,
            "check_statements.py assignment/statements.csv",
            "0 of 9 statements are ready.",
        ),
        (CASE, "check_intel.py enrich.py", "9 of 21 cases are right."),
        (CASE, "check_rules.py rules.yaml live", "3 of 4 attacks found, 5 false alarm(s)."),
        (
            CASE,
            "check_rules.py assignment/rules.yaml assignment/case",
            "1 of 1 attacks found, 2 false alarm(s).",
        ),
    ],
)
def test_starting_files_have_the_published_faults(folder, command, last_line):
    result = run(folder, *command.split())
    assert result.returncode == 1, result.stderr
    assert result.stdout.splitlines()[-1] == last_line


@pytest.mark.parametrize(
    ("folder", "command"),
    [
        (POSTURE, "check_assess.py nothing.py"),
        (POSTURE, "check_mapping.py nothing.csv"),
        (POSTURE, "check_pack.py nothing.json"),
        (ACCESS, "check_access.py nothing.py"),
        (ACCESS, "check_broker.py nothing.py"),
        (ACCESS, "check_detect.py nothing.py signins"),
        (MODEL, "check_model.py nothing.json"),
        (MODEL, "check_review.py booking/design.md nothing.csv"),
        (CASE, "check_collect.py nothing.py"),
        (CASE, "check_timeline.py nothing.py live"),
        (CASE, "check_statements.py nothing.csv"),
        (CASE, "check_intel.py nothing.py"),
        (CASE, "check_rules.py nothing.yaml live"),
        (CASE, "digests.py nothing --last x"),
    ],
)
def test_a_missing_file_is_an_error_and_not_a_result(folder, command):
    result = run(folder, *command.split())
    assert result.returncode == 2
    assert "error:" in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize(
    ("folder", "command", "last_line"),
    [
        (POSTURE, "check_assess.py", ""),
        (ACCESS, "check_access.py", ""),
        (ACCESS, "check_broker.py", ""),
        (CASE, "check_intel.py", ""),
        (CASE, "check_collect.py", "0 of 11 checks pass."),
    ],
)
def test_a_program_that_only_fails_passes_nothing(folder, command, last_line, tmp_path):
    program = tmp_path / "broken.py"
    program.write_text("raise RuntimeError('stop')\n", encoding="utf-8")
    result = run(folder, command, program)
    if last_line:
        assert result.returncode == 1
        assert result.stdout.splitlines()[-1] == last_line
    else:
        assert result.returncode == 2
        assert "error: RuntimeError: stop" in result.stderr
        assert "Traceback" not in result.stderr


# Week 19: the model


@pytest.fixture
def model():
    return json.loads(published(19, "booking/model.json"))


def check_model(model, tmp_path):
    path = tmp_path / "model.json"
    path.write_text(json.dumps(model), encoding="utf-8")
    return run(MODEL, "check_model.py", path)


def test_a_flow_that_nobody_drew_is_noticed(model, tmp_path):
    assert check_model(model, tmp_path).returncode == 0
    model["flows"].pop(0)
    assert check_model(model, tmp_path).returncode != 0


def test_a_control_without_a_test_is_noticed(model, tmp_path):
    next(t for t in model["threats"] if t["answer"] != "accept")["test"] = ""
    result = check_model(model, tmp_path)
    assert result.returncode == 1
    assert result.stdout.splitlines()[-1] == "9 of 10 checks pass."


def test_reporting_every_statement_is_not_a_review(tmp_path):
    design = (MODEL / "booking/design.md").read_text(encoding="utf-8")
    header = published(19, "booking/findings.csv").splitlines()[0].split(",")
    with (tmp_path / "all.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        for name in sorted(set(re.findall(r"\bD\d+\b", design))):
            words = [f"A long sentence about {name} that says nothing."] * (len(header) - 2)
            writer.writerow([name, "high", *words])
    result = run(MODEL, "check_review.py", "booking/design.md", tmp_path / "all.csv")
    assert result.returncode == 1
    assert result.stdout.splitlines()[-1] == "The review is not ready."


# Week 20: the case


def last_digest(folder):
    return hashlib.sha256(sorted((folder / "digests").glob("*.json"))[-1].read_bytes()).hexdigest()


def new_chain(folder):
    """What an attacker does who can write into the folder."""
    previous = ""
    for path in sorted((folder / "digests").glob("*.json")):
        digest = json.loads(path.read_text(encoding="utf-8"))
        files = {n: folder / n for n in digest["files"] if (folder / n).exists()}
        digest["files"] = {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in files.items()}
        digest["previous"] = previous
        path.write_text(json.dumps(digest), encoding="utf-8")
        previous = hashlib.sha256(path.read_bytes()).hexdigest()


def test_only_the_notebook_notices_a_chain_that_was_written_again(tmp_path):
    trail = tmp_path / "trail"
    shutil.copytree(CASE / "live/trail", trail)
    notebook = last_digest(trail)
    first = run(CASE, "digests.py", trail, "--last", notebook)
    assert "02.json was changed" in first.stdout
    assert "03.json is gone" in first.stdout
    new_chain(trail)
    second = run(CASE, "digests.py", trail, "--last", notebook)
    assert second.returncode == 1
    assert "not as in the notebook" in second.stdout
    assert second.stdout.splitlines()[-1] == "1 problem(s)."


def test_a_digest_that_was_deleted_breaks_the_chain(tmp_path):
    trail = tmp_path / "trail"
    shutil.copytree(CASE / "live/trail", trail)
    notebook = last_digest(trail)
    (trail / "digests/2026-12-17T03.json").unlink()
    assert "the chain is broken" in run(CASE, "digests.py", trail, "--last", notebook).stdout


def test_a_record_and_its_copy_are_one_source(tmp_path):
    rows = list(csv.DictReader(published(20, "statements.csv").splitlines()))
    trail_record = rows[1]["records"].split()[1]
    rows[1]["records"] = f"{trail_record} s1"
    path = tmp_path / "statements.csv"
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, rows[0])
        writer.writeheader()
        writer.writerows(rows)
    result = run(CASE, "check_statements.py", path)
    assert result.stdout.splitlines()[-1] == "8 of 9 statements are ready."


def test_silence_of_a_feed_is_never_clean(tmp_path):
    program = tmp_path / "enrich.py"
    text = published(20, "enrich.py")
    changed = text.replace('return "unknown"', 'return "no match"')
    assert changed != text
    program.write_text(changed, encoding="utf-8")
    result = run(CASE, "check_intel.py", program)
    assert "FAIL one feed did not answer" in result.stdout
    assert result.stdout.splitlines()[-1] == "19 of 21 cases are right."


@pytest.mark.parametrize(
    "condition",
    ["evt.type glob exec*", "container.id = x", "evt.type = execve and", "(evt.type = execve"],
)
def test_a_condition_that_the_tool_cannot_read_is_an_error(condition, tmp_path):
    rules = tmp_path / "rules.yaml"
    rule = {
        "rule": "A web server starts a shell", "desc": "x", "output": "x",
        "priority": "WARNING", "condition": condition,
    }  # fmt: skip
    rules.write_text(json.dumps([rule]), encoding="utf-8")
    result = run(CASE, "check_rules.py", rules, "live")
    assert result.returncode == 2
    assert "error: A web server starts a shell:" in result.stderr


def test_the_case_of_the_assignment_was_changed_after_the_collection():
    manifest = json.loads((CASE / "assignment/case/manifest.json").read_text(encoding="utf-8"))
    changed = [
        item["file"]
        for item in manifest["items"]
        if item["status"] == "collected"
        and hashlib.sha256((CASE / "assignment/case" / item["file"]).read_bytes()).hexdigest()
        != item["sha256"]
    ]
    assert changed == ["web.log"]
