import copy
import json
from collections import Counter
from pathlib import Path

import pytest

from academy_common import Severity, Status, summarise
from iam_assessment.checks import CHECKS, Settings, SnapshotError, assess

SAMPLE = json.loads(
    (Path(__file__).parents[1] / "data" / "harbourline-snapshot.json").read_text(encoding="utf-8")
)
ACCOUNT = "111122223333"
OTHER = "444455556666"
GITHUB = "token.actions.githubusercontent.com"


@pytest.fixture
def snapshot():
    return copy.deepcopy(SAMPLE)


def details(snapshot):
    return snapshot["sources"]["authorization_details"]["data"]


def results(snapshot, check_id, status=None, settings=None):
    found = [f for f in assess(snapshot, settings) if f.check_id == check_id]
    return [f for f in found if status is None or f.status is status]


def only_policy(snapshot, *statements):
    data = details(snapshot)
    for kind, inline in (
        ("UserDetailList", "UserPolicyList"),
        ("GroupDetailList", "GroupPolicyList"),
        ("RoleDetailList", "RolePolicyList"),
    ):
        for principal in data[kind]:
            principal[inline] = []
    item = data["Policies"][0]
    item["PolicyVersionList"][0]["Document"] = {"Statement": list(statements)}
    data["Policies"] = [item]
    return snapshot


def only_trust(snapshot, statement):
    data = details(snapshot)
    role = data["RoleDetailList"][0]
    role["AssumeRolePolicyDocument"] = {"Statement": statement}
    data["RoleDetailList"] = [role]
    return snapshot


def test_sample_account_failures():
    findings = assess(SAMPLE)
    failed = Counter(f.check_id for f in findings if f.status is Status.FAIL)
    assert failed == {
        "IAM-03": 1, "IAM-04": 2, "IAM-05": 1, "IAM-06": 1, "IAM-07": 2,
        "IAM-08": 2, "IAM-09": 1, "IAM-10": 1, "IAM-11": 1,
    }  # fmt: skip
    assert not summarise(findings).complete  # us-east-1 could not be read


@pytest.mark.parametrize(
    "source", ["account_summary", "credential_report", "authorization_details"]
)
def test_unreadable_source_is_never_a_pass(snapshot, source):
    snapshot["sources"][source] = {"ok": False, "error": "AccessDenied"}
    affected = {c.check_id for c in CHECKS if c.source == source}
    found = [f for f in assess(snapshot) if f.check_id in affected]
    assert len(found) == len(affected)
    assert {f.status for f in found} == {Status.NOT_ASSESSED}


def test_no_access_at_all_gives_no_score(snapshot):
    denied = {"ok": False, "error": "AccessDenied"}
    snapshot["sources"] = dict.fromkeys(snapshot["sources"], denied)
    snapshot["access_analyzer"] = {"eu-west-2": denied}
    summary = summarise(assess(snapshot))
    assert summary.score is None
    assert summary.coverage == 0


def test_malformed_source_is_an_error_and_other_checks_still_run(snapshot):
    snapshot["sources"]["credential_report"]["data"] = {"rows": [{"user": "x"}]}
    assert [f.status for f in results(snapshot, "IAM-03")] == [Status.ERROR]
    assert results(snapshot, "IAM-01", Status.PASS)


@pytest.mark.parametrize("bad", [{}, [], {"collected_at": "2026-01-01T00:00:00"}])
def test_invalid_snapshot_is_rejected(bad):
    with pytest.raises(SnapshotError):
        assess(bad)


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ({"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}, (Status.PASS, Status.PASS)),
        ({"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}, (Status.FAIL, Status.FAIL)),
        (
            {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0, "AccountPasswordPresent": 0},
            (Status.PASS, Status.PASS),
        ),
    ],
)
def test_root(snapshot, summary, expected):
    snapshot["sources"]["account_summary"]["data"] = summary
    found = (results(snapshot, "IAM-01")[0].status, results(snapshot, "IAM-02")[0].status)
    assert found == expected


def test_key_age_boundary(snapshot):
    fails = results(snapshot, "IAM-04", Status.FAIL, Settings(max_key_age_days=412))
    assert [f.evidence["age_days"] for f in fails] == [731]


def test_never_used_credential_is_measured_from_creation(snapshot):
    row = snapshot["sources"]["credential_report"]["data"]["rows"][2]
    row["access_key_1_last_used_date"] = "N/A"
    fails = results(snapshot, "IAM-05", Status.FAIL)
    assert any("never used in 412 days" in f.description for f in fails)


@pytest.mark.parametrize(
    ("statement", "admin"),
    [
        ({"Effect": "Allow", "Action": "*", "Resource": "*"}, True),
        ({"Effect": "Allow", "Action": ["s3:Get*", "*:*"], "Resource": ["*"]}, True),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, True),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b/*"}, False),
        ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, False),
    ],
)
def test_admin_policy(snapshot, statement, admin):
    found = results(only_policy(snapshot, statement), "IAM-06")
    assert [f.status for f in found] == [Status.FAIL if admin else Status.PASS]


ESCALATE = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, Status.FAIL),
        ({"Action": "IAM:pass*"}, Status.FAIL),
        ({"Action": "iam:*"}, Status.FAIL),
        ({"Resource": f"arn:aws:iam::{ACCOUNT}:role/*"}, Status.FAIL),
        ({"Resource": f"arn:aws:iam::{ACCOUNT}:role/booking-api"}, Status.PASS),
        ({"Action": "iam:List*"}, Status.PASS),
        ({"Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}},
         Status.NOT_ASSESSED),
    ],
)  # fmt: skip
def test_escalation(snapshot, change, expected):
    found = results(only_policy(snapshot, ESCALATE | change), "IAM-08")
    assert [f.status for f in found] == [expected]


def test_only_the_default_policy_version_counts(snapshot):
    only_policy(snapshot, {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
    old = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
    details(snapshot)["Policies"][0]["PolicyVersionList"].append(
        {"VersionId": "v0", "IsDefaultVersion": False, "Document": old}
    )
    assert not results(snapshot, "IAM-06", Status.FAIL)


def aws_trust(principal, condition=None):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    return statement | ({"Condition": condition} if condition else {})


@pytest.mark.parametrize(
    ("statement", "status", "severity"),
    [
        (aws_trust("*"), Status.FAIL, Severity.CRITICAL),
        (aws_trust({"AWS": "*"}), Status.FAIL, Severity.CRITICAL),
        (aws_trust({"AWS": OTHER}), Status.FAIL, Severity.MEDIUM),
        (aws_trust({"AWS": f"arn:aws:iam::{OTHER}:root"}), Status.FAIL, Severity.MEDIUM),
        (aws_trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), Status.PASS, None),
        (aws_trust({"Service": "ec2.amazonaws.com"}), Status.PASS, None),
        (aws_trust({"AWS": OTHER}, {"StringEquals": {"sts:ExternalId": "a1"}}), Status.PASS, None),
        (aws_trust({"AWS": OTHER}, {"StringLike": {"sts:ExternalId": "*"}}),
         Status.NOT_ASSESSED, None),
        (aws_trust("*", {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/x"}}),
         Status.NOT_ASSESSED, None),
        (aws_trust({"AWS": OTHER}, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
         Status.NOT_ASSESSED, None),
    ],
)  # fmt: skip
def test_external_trust(snapshot, statement, status, severity):
    (found,) = results(only_trust(snapshot, statement), "IAM-09")
    assert found.status is status
    assert severity is None or found.severity is severity


@pytest.mark.parametrize(
    ("condition", "passes"),
    [
        (None, False),
        ({"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}}, False),
        ({"StringLike": {f"{GITHUB}:sub": "repo:*"}}, False),
        ({"StringLike": {f"{GITHUB}:sub": "repo:harbour*/app:*"}}, False),
        ({"StringEqualsIfExists": {f"{GITHUB}:sub": "repo:harbourline/app:*"}}, False),
        ({"ForAllValues:StringLike": {f"{GITHUB}:sub": "repo:harbourline/app:*"}}, False),
        ({"StringLike": {f"{GITHUB}:sub": ["repo:harbourline/app:*", "repo:*"]}}, False),
        ({"StringLike": {f"{GITHUB}:sub": "repo:harbourline/*"}}, True),
        ({"StringEquals": {f"{GITHUB}:sub": "repo:harbourline/app:ref:refs/heads/main"}}, True),
    ],
)
def test_oidc_trust(snapshot, condition, passes):
    provider = {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/{GITHUB}"}
    (found,) = results(only_trust(snapshot, aws_trust(provider, condition)), "IAM-10")
    assert found.status is (Status.PASS if passes else Status.FAIL)


@pytest.mark.parametrize(
    ("kind", "state", "expected"),
    [
        ("ACCOUNT", "ACTIVE", Status.PASS),
        ("ORGANIZATION", "ACTIVE", Status.PASS),
        ("ACCOUNT", "FAILED", Status.FAIL),
        ("ACCOUNT_UNUSED_ACCESS", "ACTIVE", Status.FAIL),
    ],
)
def test_analyzer(snapshot, kind, state, expected):
    item = {"name": "a", "type": kind, "status": state}
    snapshot["access_analyzer"] = {"eu-west-2": {"ok": True, "data": [item]}}
    assert results(snapshot, "IAM-11")[0].status is expected
