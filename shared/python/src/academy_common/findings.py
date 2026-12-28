"""One finding model for every project.

A check that could not run must never look like a check that passed, so
"could not tell" has its own states and is left out of the score.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    PASS = "PASS"  # noqa: S105  # nosec
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_ASSESSED = "NOT_ASSESSED"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Higher means more severe."""
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


@dataclass(frozen=True)
class Finding:
    """The result of one check against one resource."""

    check_id: str
    title: str
    status: Status
    severity: Severity
    resource: str
    description: str
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("check_id", "title", "resource", "description"):
            if not getattr(self, name).strip():
                raise ValueError(f"{name} must not be empty")
        if self.status is Status.FAIL and not self.remediation.strip():
            raise ValueError(f"{self.check_id}: a failed check needs a remediation")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Summary:
    total: int
    by_status: dict[str, int]
    failed_by_severity: dict[str, int]
    score: float | None
    coverage: float | None

    @property
    def complete(self) -> bool:
        """True only if at least one check ran and every check gave an answer."""
        return self.coverage == 100.0


def summarise(findings: Iterable[Finding]) -> Summary:
    """Count results. Score and coverage are None when there is nothing to measure."""
    items = list(findings)
    status = Counter(item.status.value for item in items)
    failed = Counter(i.severity.value for i in items if i.status is Status.FAIL)
    assessed = status[Status.PASS.value] + status[Status.FAIL.value]
    return Summary(
        total=len(items),
        by_status={s.value: status[s.value] for s in Status},
        failed_by_severity={s.value: failed[s.value] for s in Severity},
        score=_percent(status[Status.PASS.value], assessed),
        coverage=_percent(assessed, len(items)),
    )


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Failures first, most severe first, then errors, gaps and passes."""
    order = {Status.FAIL: 0, Status.ERROR: 1, Status.NOT_ASSESSED: 2, Status.PASS: 3}
    return sorted(
        findings,
        key=lambda f: (order[f.status], -f.severity.rank, f.check_id, f.resource),
    )


def _percent(part: int, whole: int) -> float | None:
    if not whole:
        return None
    if part == whole:
        return 100.0
    # Never let rounding turn "almost all" into 100%.
    return min(round(100 * part / whole, 1), 99.9)
