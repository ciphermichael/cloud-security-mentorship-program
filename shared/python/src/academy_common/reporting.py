"""Render findings. Every value is treated as untrusted input."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable
from datetime import datetime

from academy_common.findings import Finding, Severity, sort_findings, summarise

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_HEADINGS = ("Status", "Severity", "Check", "Resource", "Description", "Remediation")


def _plain(value: object) -> str:
    """Remove control characters, which could forge lines or terminal output."""
    return _CONTROL.sub(" ", str(value))


def _cells(finding: Finding) -> tuple[str, ...]:
    return (
        finding.status.value,
        finding.severity.value,
        finding.check_id,
        finding.resource,
        finding.description,
        finding.remediation or "-",
    )


def _overview(findings: list[Finding]) -> str:
    summary = summarise(findings)
    score = "not available" if summary.score is None else f"{summary.score}%"
    coverage = "none" if summary.coverage is None else f"{summary.coverage}%"
    failed = ", ".join(f"{summary.failed_by_severity[s.value]} {s.value.lower()}" for s in Severity)
    text = f"Score: {score}. Coverage: {coverage}. Failed: {failed}."
    if not summary.complete:
        text += " INCOMPLETE: some checks could not be assessed."
    return text


def to_json(findings: Iterable[Finding], *, subject: str, generated: datetime) -> str:
    items = sort_findings(findings)
    summary = summarise(items)
    document = {
        "schema_version": "1.0",
        "subject": subject,
        "generated_at": generated.isoformat(),
        "summary": {
            "total": summary.total,
            "score": summary.score,
            "coverage": summary.coverage,
            "complete": summary.complete,
            "by_status": summary.by_status,
            "failed_by_severity": summary.failed_by_severity,
        },
        "findings": [item.to_dict() for item in items],
    }
    return json.dumps(document, indent=2, sort_keys=False) + "\n"


def to_markdown(
    findings: Iterable[Finding], *, title: str, subject: str, generated: datetime
) -> str:
    def esc(value: object) -> str:
        return html.escape(_MARKDOWN.sub(r"\\\1", _plain(value)), quote=False)

    items = sort_findings(findings)
    lines = [
        f"# {esc(title)}",
        "",
        f"- Subject: {esc(subject)}",
        f"- Generated: {generated.isoformat()}",
        f"- {_overview(items)}",
        "",
        "| " + " | ".join(_HEADINGS) + " |",
        "|" + " --- |" * len(_HEADINGS),
    ]
    lines += ["| " + " | ".join(map(esc, _cells(item))) + " |" for item in items]
    return "\n".join(lines) + "\n"


def to_html(findings: Iterable[Finding], *, title: str, subject: str, generated: datetime) -> str:
    def esc(value: object) -> str:
        return html.escape(_plain(value), quote=True)

    items = sort_findings(findings)
    head = "".join(f'<th scope="col">{name}</th>' for name in _HEADINGS)
    body = "\n".join(
        "<tr>" + "".join(f"<td>{esc(cell)}</td>" for cell in _cells(item)) + "</tr>"
        for item in items
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'">
<title>{esc(title)}</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #bbb; padding: .5rem; text-align: left;
          vertical-align: top; overflow-wrap: anywhere; }}
th {{ background: #eee; }}
</style>
</head>
<body>
<h1>{esc(title)}</h1>
<p>Subject: {esc(subject)}<br>Generated: {esc(generated.isoformat())}</p>
<p><strong>{esc(_overview(items))}</strong></p>
<table>
<thead><tr>{head}</tr></thead>
<tbody>
{body}
</tbody>
</table>
</body>
</html>
"""


def to_console(findings: Iterable[Finding], *, title: str, subject: str) -> str:
    items = sort_findings(findings)
    lines = [_plain(title), f"Subject: {_plain(subject)}", _overview(items), ""]
    for item in items:
        lines.append(
            f"{item.status.value:<13}{item.severity.value:<10}{item.check_id:<12}"
            f"{_plain(item.resource)}"
        )
        lines.append(f"{'':<13}{_plain(item.description)}")
    return "\n".join(lines) + "\n"
