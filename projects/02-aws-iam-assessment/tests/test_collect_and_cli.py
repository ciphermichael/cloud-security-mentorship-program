import json
import stat
from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber
from moto import mock_aws

from academy_common import Status
from iam_assessment import cli, collector
from iam_assessment.checks import assess
from iam_assessment.cli import main

DATA = Path(__file__).parents[1] / "data"
SAMPLE = str(DATA / "harbourline-snapshot.json")
POLICY = Path(__file__).parents[1] / "policies" / "collector-permissions.json"


@pytest.fixture
def aws(monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setattr(collector.time, "sleep", lambda _: None)
    # moto does not cover this service, so the analyzer call is replaced.
    monkeypatch.setattr(collector, "_analyzers", lambda session, region: [])
    with mock_aws():
        yield boto3.Session(region_name="eu-west-2")


def test_collected_snapshot_can_be_assessed(aws):
    iam = aws.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Not-A-Real-Password-1")  # noqa: S106
    document = {
        "Version": "2012-10-17",
        "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"},
    }
    iam.create_policy(PolicyName="wide", PolicyDocument=json.dumps(document))

    snapshot = json.loads(json.dumps(collector.collect(aws, ["eu-west-2"]), default=cli._encode))
    failed = {f.check_id for f in assess(snapshot) if f.status is Status.FAIL}

    assert all(source["ok"] for source in snapshot["sources"].values())
    assert {"IAM-03", "IAM-06", "IAM-11"} <= failed


def test_analyzer_listing():
    session = boto3.Session("testing", "testing", region_name="eu-west-2")
    client = session.client("accessanalyzer")
    analyzer = {
        "arn": "arn:aws:access-analyzer:eu-west-2:111122223333:analyzer/main",
        "name": "main",
        "type": "ACCOUNT",
        "createdAt": "2026-01-01T00:00:00Z",
        "status": "ACTIVE",
    }
    with Stubber(client) as stub:
        stub.add_response("list_analyzers", {"analyzers": [analyzer]}, {})
        fake = SimpleNamespace(client=lambda *_, **__: client)
        assert collector._analyzers(fake, "eu-west-2") == [
            {"name": "main", "type": "ACCOUNT", "status": "ACTIVE"}
        ]


def test_denied_calls_are_recorded_not_hidden(aws, monkeypatch):
    def denied(_):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "Any")

    monkeypatch.setattr(collector, "_authorization_details", denied)
    source = collector.collect(aws, ["eu-west-2"])["sources"]["authorization_details"]
    assert source == {"ok": False, "error": "AccessDenied"}


def test_report_that_never_completes_is_a_timeout(aws, monkeypatch):
    monkeypatch.setattr(collector, "_credential_report", lambda _: None)
    source = collector.collect(aws, ["eu-west-2"])["sources"]["credential_report"]
    assert source == {"ok": False, "error": "Timeout"}


def test_collector_permissions_are_read_only():
    (statement,) = json.loads(POLICY.read_text(encoding="utf-8"))["Statement"]
    # GenerateCredentialReport builds a report. It does not change IAM.
    names = [action.split(":")[1] for action in statement["Action"]]
    assert all(n.startswith(("Get", "List")) or n == "GenerateCredentialReport" for n in names)


@pytest.mark.parametrize("form", ["console", "json", "markdown", "html"])
def test_every_format_renders_the_sample(form, capsys):
    assert main(["assess", SAMPLE, "--format", form]) == cli.EXIT_FAILED
    assert "IAM-06" in capsys.readouterr().out


def test_incomplete_result_has_its_own_exit_code(capsys):
    assert main(["assess", SAMPLE, "--fail-on", "critical"]) == cli.EXIT_INCOMPLETE
    assert "INCOMPLETE" in capsys.readouterr().out


def test_report_is_private_and_not_replaced_by_accident(tmp_path, capsys):
    target = tmp_path / "report.html"
    command = ["assess", SAMPLE, "--format", "html", "--output", str(target)]
    assert main(command) == cli.EXIT_FAILED
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert main(command) == cli.EXIT_USAGE
    assert "exists" in capsys.readouterr().err
    assert main([*command, "--force"]) == cli.EXIT_FAILED


@pytest.mark.parametrize("text", ["not json", "{}", "[]"])
def test_bad_snapshot_is_a_usage_error(tmp_path, text, capsys):
    path = tmp_path / "bad.json"
    path.write_text(text, encoding="utf-8")
    assert main(["assess", str(path)]) == cli.EXIT_USAGE
    assert "error:" in capsys.readouterr().err


def test_committed_sample_report_is_current(capsys):
    main(["assess", SAMPLE, "--format", "markdown"])
    expected = (DATA / "sample-report.md").read_text(encoding="utf-8")
    assert capsys.readouterr().out == expected
