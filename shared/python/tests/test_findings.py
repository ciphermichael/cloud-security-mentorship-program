import json
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError, NoCredentialsError

from academy_common import Finding, Severity, Status, reporting, summarise
from academy_common.aws import attempt
from academy_common.findings import sort_findings

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def make(status=Status.PASS, severity=Severity.HIGH, **changes):
    values = {
        "check_id": "T-01",
        "title": "Test",
        "status": status,
        "severity": severity,
        "resource": "thing",
        "description": "Something",
        "remediation": "Fix it",
    }
    return Finding(**(values | changes))


@pytest.mark.parametrize("statuses", [[], [Status.ERROR], [Status.NOT_ASSESSED] * 3])
def test_nothing_assessed_has_no_score(statuses):
    summary = summarise(make(s) for s in statuses)
    assert summary.score is None
    assert not summary.complete


def test_gaps_lower_coverage_and_do_not_raise_score():
    summary = summarise([make(), make(Status.FAIL), make(Status.ERROR), make(Status.NOT_ASSESSED)])
    assert (summary.score, summary.coverage) == (50.0, 50.0)


def test_rounding_never_reports_a_false_100():
    summary = summarise([make()] * 9999 + [make(Status.FAIL)])
    assert summary.score == 99.9


def test_failure_needs_a_remediation():
    with pytest.raises(ValueError, match="remediation"):
        make(Status.FAIL, remediation=" ")


def test_worst_failure_sorts_first():
    items = [make(), make(Status.FAIL, Severity.LOW), make(Status.FAIL, Severity.CRITICAL)]
    assert [i.severity for i in sort_findings(items)][:2] == [Severity.CRITICAL, Severity.LOW]


def test_html_escapes_attacker_controlled_values():
    item = make(resource='"><img src=x onerror=alert(1)>', description="<script>x</script>")
    page = reporting.to_html([item], title="<b>t</b>", subject="s", generated=NOW)
    assert "<script" not in page
    assert "<img" not in page
    assert "<b>" not in page
    assert "&lt;script&gt;" in page


def test_markdown_keeps_values_inside_their_cell():
    item = make(resource="a|b\n# heading", description="[x](javascript:alert(1)) <b>")
    page = reporting.to_markdown([item], title="t", subject="s", generated=NOW)
    row = page.splitlines()[-1]
    assert r"a\|b \# heading" in row
    assert "[x](" not in row
    assert "<b>" not in row


def test_console_strips_terminal_control_codes():
    text = reporting.to_console([make(resource="a\x1b[2Jb")], title="t", subject="s")
    assert "\x1b" not in text


def test_json_marks_incomplete_results():
    text = reporting.to_json([make(Status.ERROR)], subject="s", generated=NOW)
    summary = json.loads(text)["summary"]
    assert summary["score"] is None
    assert summary["complete"] is False


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ClientError({"Error": {"Code": "AccessDenied"}}, "ListUsers"), "AccessDenied"),
        (NoCredentialsError(), "NoCredentialsError"),
    ],
)
def test_attempt_returns_error_code(error, code):
    def call():
        raise error

    assert attempt(call) == (None, code)
