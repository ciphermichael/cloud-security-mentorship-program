"""Command line for the IAM assessment."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError

from academy_common import Finding, Severity, Status, reporting, summarise
from academy_common.aws import session
from iam_assessment.checks import Settings, SnapshotError, assess
from iam_assessment.collector import CollectionError, collect

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3
TITLE = "AWS IAM assessment"


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        return args.run(args)
    except (CollectionError, SnapshotError, BotoCoreError, OSError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="iam-assessment", description=__doc__)
    commands = parser.add_subparsers(required=True)

    get = commands.add_parser("collect", help="read IAM from AWS into a snapshot file")
    get.add_argument("--profile", help="AWS CLI profile")
    get.add_argument(
        "--region",
        action="append",
        required=True,
        help="region to check for Access Analyzer; repeat for more",
    )
    get.add_argument("--output", type=Path, required=True)
    get.add_argument("--force", action="store_true", help="replace an existing file")
    get.set_defaults(run=_collect)

    run = commands.add_parser("assess", help="assess a snapshot file; needs no AWS access")
    run.add_argument("snapshot", type=Path)
    run.add_argument("--format", choices=("console", "json", "markdown", "html"), default="console")
    run.add_argument("--output", type=Path, help="write to a file instead of the screen")
    run.add_argument("--force", action="store_true", help="replace an existing file")
    run.add_argument("--max-key-age", type=_days, default=90, metavar="DAYS")
    run.add_argument("--max-unused", type=_days, default=45, metavar="DAYS")
    run.add_argument(
        "--fail-on",
        choices=[s.value.lower() for s in Severity],
        default="high",
        help="exit with 1 for a failure at or above this severity",
    )
    run.set_defaults(run=_assess)
    return parser


def _days(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _collect(args: argparse.Namespace) -> int:
    snapshot = collect(session(args.profile), args.region)
    _write(args.output, json.dumps(snapshot, indent=2, default=_encode) + "\n", args.force)
    print(f"Snapshot of account {snapshot['account_id']} written to {args.output}")
    sources = [*snapshot["sources"].values(), *snapshot["access_analyzer"].values()]
    return EXIT_OK if all(source["ok"] for source in sources) else EXIT_INCOMPLETE


def _encode(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"cannot store {type(value).__name__}")


def _assess(args: argparse.Namespace) -> int:
    snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
    findings = assess(snapshot, Settings(args.max_key_age, args.max_unused))
    subject = f"AWS account {snapshot['account_id']}"
    when = datetime.fromisoformat(snapshot["collected_at"])
    if args.format == "json":
        text = reporting.to_json(findings, subject=subject, generated=when)
    elif args.format == "console":
        text = reporting.to_console(findings, title=TITLE, subject=subject)
    else:
        render = reporting.to_html if args.format == "html" else reporting.to_markdown
        text = render(findings, title=TITLE, subject=subject, generated=when)

    if args.output:
        _write(args.output, text, args.force)
        print(f"Report written to {args.output}")
    else:
        print(text, end="")
    return _exit_code(findings, Severity(args.fail_on.upper()))


def _exit_code(findings: list[Finding], threshold: Severity) -> int:
    if any(f.status is Status.FAIL and f.severity.rank >= threshold.rank for f in findings):
        return EXIT_FAILED
    return EXIT_OK if summarise(findings).complete else EXIT_INCOMPLETE


def _write(path: Path, text: str, force: bool) -> None:
    """Create the file for the owner only, since it describes account weaknesses."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(text)
