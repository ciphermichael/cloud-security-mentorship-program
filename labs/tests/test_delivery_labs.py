"""The checkers of weeks 13 to 16 must notice wrong work and broken tools."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LABS = Path(__file__).resolve().parents[1]
PIPELINE = LABS / "week-13-pipeline"
SCANNING = LABS / "week-14-scanning"
SITES = LABS / "week-15-dast-and-images"
CLUSTER = LABS / "week-16-kubernetes"


def run(script, *arguments, path=None):
    environment = {**os.environ, "PATH": str(path)} if path else None
    return subprocess.run(  # noqa: S603
        [sys.executable, str(script), *map(str, arguments)], env=environment,
        cwd=script.parent, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("script", "folder", "last_line"),
    [
        (PIPELINE / "simulate.py", "booking", "1 of 9 scenarios end well."),
        (PIPELINE / "simulate.py", "assignment", "1 of 8 scenarios end well."),
        (SITES / "check_site.py", "shop", "3 of 13 checks pass."),
        (SITES / "check_site.py", "portal", "6 of 14 checks pass."),
    ],
)
def test_starting_files_have_the_published_faults(script, folder, last_line):
    result = run(script, folder)
    assert result.returncode == 1, result.stderr
    assert result.stdout.splitlines()[-1] == last_line


def test_the_simulator_refuses_an_expression_it_does_not_know(tmp_path):
    shutil.copytree(PIPELINE / "booking", tmp_path / "booking")
    for workflow in (tmp_path / "booking").rglob(".github/workflows/*.yml"):
        text = workflow.read_text(encoding="utf-8")
        workflow.write_text(
            text.replace("steps:", "steps:\n      - run: echo ${{ fromJSON(vars.X) }}", 1),
            encoding="utf-8",
        )
    result = run(PIPELINE / "simulate.py", tmp_path / "booking")
    assert result.returncode == 2
    assert "error:" in result.stderr


# Week 14: the gate


@pytest.fixture
def release(tmp_path):
    """A release with one vulnerable package and a clean Semgrep report."""
    advisories = json.loads((SCANNING / "advisories.json").read_text(encoding="utf-8"))
    (tmp_path / "requirements.txt").write_text("pillow==9.5.0\n", encoding="utf-8")
    report = {"errors": [], "paths": {"scanned": ["app.py"]}, "results": []}
    (tmp_path / "code.json").write_text(json.dumps(report), encoding="utf-8")
    ids = [
        (item["id"], item["known_exploited"])
        for item in advisories["advisories"]
        if item["package"] == "pillow"
    ]

    def gate(**decision):
        decisions = [
            {
                "ids": [name],
                "reason": "We looked at this together, and it is written down.",
                **decision,
            }
            for name, _ in ids
        ]
        (tmp_path / "triage.json").write_text(json.dumps(decisions), encoding="utf-8")
        return run(
            SCANNING / "gate.py", tmp_path, "--code", tmp_path / "code.json",
            "--today", "2026-12-28", "--all",
        )  # fmt: skip

    gate.folder = tmp_path
    return gate


@pytest.mark.parametrize(
    ("expires", "message"),
    [
        ("2026-12-27", "the acceptance ended on 2026-12-27"),
        ("2027-06-01", "at most 90 days are allowed"),
        ("soon", "needs a date in 'expires'"),
        ("2027-01-31", "attackers use this now, so it cannot be accepted"),
    ],
)
def test_the_gate_stops_a_weak_acceptance(release, expires, message):
    result = release(status="accepted", owner="web team", expires=expires)
    assert result.returncode == 1, result.stderr
    assert message in result.stdout
    assert result.stdout.splitlines()[-1] == "The release is stopped."


def test_not_affected_needs_evidence(release):
    decision = {"status": "not_affected", "justification": "vulnerable_code_not_present"}
    assert "name the 'evidence'" in release(**decision).stdout
    assert release(**decision, evidence="app.py:12").returncode == 0


@pytest.mark.parametrize(
    ("file", "content", "message"),
    [
        ("requirements.txt", "pillow>=9\n", "use an exact version"),
        ("requirements.txt", "unknown-package==1.0\n", "not assessed"),
        ("code.json", '{"errors": [], "paths": {"scanned": []}, "results": []}', "no files"),
        ("code.json", '{"errors": ["x"], "paths": {"scanned": ["a"]}}', "not scanned completely"),
        ("code.json", "", "error:"),
    ],
)
def test_the_gate_never_guesses(release, file, content, message):
    (release.folder / file).write_text(content, encoding="utf-8")
    result = release(status="not_affected")
    assert result.returncode == 2
    assert message in result.stderr


# Week 15: scanning and images


@pytest.mark.parametrize(
    "address",
    ["http://example.com", "https://127.0.0.1", "http://127.0.0.1.example.com", "http://10.0.0.1"],
)
def test_the_scanner_refuses_other_computers(address):
    result = run(SITES / "probe.py", address)
    assert result.returncode == 2
    assert "only http addresses on this computer are allowed" in result.stderr


def test_a_missing_docker_is_an_error(tmp_path):
    result = run(SITES / "check_image.py", "shop", "shop:1.0", path=tmp_path)
    assert result.returncode == 2
    assert "0 of" not in result.stdout


# Week 16: policies and the cluster


def fake_tool(folder, name, stderr="", stdout="", code=0):
    tool = folder / name
    tool.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.write({stdout!r})\nsys.stderr.write({stderr!r})\nsys.exit({code})\n",
        encoding="utf-8",
    )
    tool.chmod(0o755)
    return folder


def test_a_broken_policy_does_not_count_as_a_refusal(tmp_path):
    path = fake_tool(tmp_path, "conftest", stderr="Error: rego_parse_error", code=1)
    result = run(CLUSTER / "check_policy.py", "pipeline", "policy", "cases/pods", path=path)
    assert result.returncode == 2
    assert "rego_parse_error" in result.stderr


@pytest.mark.parametrize(
    ("stderr", "code", "status"),
    [
        ('namespaces "booking" not found', 1, 2),
        ("denied request by ValidatingAdmissionPolicy 'x'", 1, 1),  # Good cases are refused too.
        ("", 0, 1),
    ],
)
def test_only_the_policy_itself_counts_as_a_refusal(tmp_path, stderr, code, status):
    path = fake_tool(tmp_path, "kubectl", stderr=stderr, code=code)
    result = run(CLUSTER / "check_policy.py", "cluster", "cases/pods", path=path)
    assert result.returncode == status


@pytest.mark.parametrize("name", ["maybe.yaml", None])
def test_cases_must_say_what_they_expect(tmp_path, name):
    if name:
        (tmp_path / name).write_text("kind: Pod\n", encoding="utf-8")
    result = run(CLUSTER / "check_policy.py", "cluster", tmp_path)
    assert result.returncode == 2


@pytest.mark.parametrize(
    ("check", "stderr"),
    [
        # A connection that was never tried must not look like a refused connection.
        ({"kind": "reach", "from": "a/b", "to": "c:1", "expect": False}, "deployment not found"),
        (
            {"kind": "may", "account": "a/b", "do": "get pods", "in": "a", "expect": False},
            "refused",
        ),
        ({"kind": "refuses-privileged", "namespace": "a"}, "connection refused"),
        ({"kind": "unknown"}, ""),
    ],
)
def test_a_broken_cluster_is_an_error_and_not_a_pass(tmp_path, check, stderr):
    checks = tmp_path / "checks.json"
    checks.write_text(json.dumps([{"name": "x", **check}]), encoding="utf-8")
    path = fake_tool(tmp_path, "kubectl", stderr=stderr, code=1)
    result = run(CLUSTER / "check_cluster.py", checks, path=path)
    assert result.returncode == 2
    assert "ok" not in result.stdout


def test_a_refused_connection_passes_only_if_the_command_ran(tmp_path):
    checks = tmp_path / "checks.json"
    check = {"name": "x", "kind": "reach", "from": "a/b", "to": "c:1", "expect": False}
    checks.write_text(json.dumps([check]), encoding="utf-8")
    path = fake_tool(
        tmp_path, "kubectl", stderr="TIMEOUT\ncommand terminated with exit code 1\n", code=1
    )
    result = run(CLUSTER / "check_cluster.py", checks, path=path)
    assert result.returncode == 0, result.stderr
