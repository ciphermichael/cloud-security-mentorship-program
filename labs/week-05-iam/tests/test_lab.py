"""Check the evaluator, and that the published lab guide gives working answers."""

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

LAB = Path(__file__).parents[1]
GUIDE = LAB.parents[1] / "weeks" / "week-05-identity-and-access" / "lab-guide.md"

spec = importlib.util.spec_from_file_location("week5_evaluate", LAB / "evaluate.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)

ALLOW_ALL = {
    "Version": "2012-10-17",
    "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"},
}
REQUEST = {"action": "s3:GetObject", "resource": "arn:aws:s3:::b/k", "context": {"k": "v"}}


def policy(**changes):
    statement = {"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"} | changes
    return {"Version": "2012-10-17", "Statement": [statement]}


def guide_block(name):
    """Return the code block that follows a ``<!-- test: name -->`` marker."""
    pattern = rf"<!-- test: {name} -->\s*```\w+\n(.*?)```"
    return re.search(pattern, GUIDE.read_text(encoding="utf-8"), re.DOTALL).group(1)


@pytest.mark.parametrize(
    ("policies", "decision", "reason"),
    [
        ({"identity": policy()}, "Allow", "allowed by identity"),
        ({"identity": policy(Action="S3:getobject")}, "Allow", "allowed"),
        ({"identity": policy(Action="ec2:*")}, "Deny", "no allow in identity"),
        ({"identity": policy(Resource="arn:aws:s3:::B/*")}, "Deny", "no allow in identity"),
        ({"identity": ALLOW_ALL, "scp": policy(Action="ec2:*")}, "Deny", "no allow in scp"),
        ({"identity": ALLOW_ALL, "boundary": policy(Action="ec2:*")}, "Deny", "in boundary"),
        ({"identity": ALLOW_ALL, "boundary": policy(Effect="Deny")}, "Deny", "explicit deny"),
    ],
)
def test_layers(policies, decision, reason):
    actual = ev.decide(policies, REQUEST)
    assert actual[0] == decision
    assert reason in actual[1]


@pytest.mark.parametrize(
    ("condition", "met"),
    [
        ({"StringEquals": {"K": ["x", "v"]}}, True),
        ({"StringLike": {"k": "V*"}}, False),
        ({"StringNotEquals": {"k": ["x", "v"]}}, False),
        ({"StringNotEquals": {"missing": "x"}}, True),
        ({"StringEquals": {"missing": "x"}}, False),
        ({"StringEqualsIfExists": {"missing": "x"}}, True),
        ({"StringEquals": {"k": "v"}, "Bool": {"missing": "true"}}, False),
    ],
)
def test_conditions(condition, met):
    decision, _ = ev.decide({"identity": policy(Condition=condition)}, REQUEST)
    assert decision == ("Allow" if met else "Deny")


@pytest.mark.parametrize(
    "changes",
    [
        {"Principal": "*"},
        {"Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}},
        {"NotAction": "s3:*"},
        {"Effect": "allow"},
    ],
)
def test_unsupported_policy_is_an_error_not_a_guess(changes):
    with pytest.raises(ev.PolicyError):
        ev.decide({"identity": policy(**changes)}, REQUEST)


@pytest.mark.parametrize("exercise", ["booking-api", "assignment"])
def test_starting_policies_are_wrong(exercise, capsys):
    assert ev.main([str(LAB / exercise)]) == ev.EXIT_MISMATCH
    assert "WRONG" in capsys.readouterr().out


def test_lab_guide_policy_is_correct():
    policies, requests = ev.load(LAB / "booking-api")
    policies["identity"] = json.loads(guide_block("booking-api"))
    assert all(ev.decide(policies, r)[0] == r["expected"] for r in requests)


def test_lab_guide_azure_script_gives_the_published_output(tmp_path):
    script = tmp_path / "review_azure.py"
    script.write_text(guide_block("azure-script"), encoding="utf-8")
    run = subprocess.run(  # noqa: S603 - runs our own published example
        [sys.executable, str(script)], cwd=LAB, capture_output=True, text=True, check=True
    )
    assert run.stdout == guide_block("azure-output")
