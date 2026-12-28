"""Collect IAM configuration into a snapshot, using read-only calls.

Collection is separate from assessment so that results can be repeated,
reviewed offline and tested without an AWS account. A source that cannot be
read is recorded with its error and is never replaced with an empty result.
"""

from __future__ import annotations

import csv
import io
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import boto3

from academy_common.aws import CLIENT_CONFIG, attempt

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0"
REPORT_ATTEMPTS = 20
REPORT_WAIT_SECONDS = 2


class CollectionError(Exception):
    """The account could not be identified, so nothing can be assessed."""


def collect(session: boto3.Session, regions: list[str]) -> dict[str, Any]:
    """Return a snapshot of IAM for the account behind ``session``."""
    identity, error = attempt(
        lambda: session.client("sts", config=CLIENT_CONFIG).get_caller_identity()
    )
    if error:
        raise CollectionError(f"cannot identify the AWS account: {error}")

    iam = session.client("iam", config=CLIENT_CONFIG)
    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": datetime.now(UTC).isoformat(),
        "account_id": identity["Account"],
        "sources": {
            "account_summary": _source(lambda: iam.get_account_summary()["SummaryMap"]),
            "credential_report": _source(lambda: _credential_report(iam)),
            "authorization_details": _source(lambda: _authorization_details(iam)),
        },
        "access_analyzer": {
            region: _source(lambda region=region: _analyzers(session, region)) for region in regions
        },
    }


def _source(call: Callable[[], Any]) -> dict[str, Any]:
    data, error = attempt(call)
    if error:
        logger.warning("Source could not be read: %s", error)
        return {"ok": False, "error": error}
    if data is None:
        return {"ok": False, "error": "Timeout"}
    return {"ok": True, "data": data}


def _credential_report(iam: Any) -> dict[str, Any] | None:
    for _ in range(REPORT_ATTEMPTS):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            report = iam.get_credential_report()
            text = report["Content"].decode("utf-8")
            return {
                "generated_at": report["GeneratedTime"],
                "rows": list(csv.DictReader(io.StringIO(text))),
            }
        time.sleep(REPORT_WAIT_SECONDS)
    return None


def _authorization_details(iam: Any) -> dict[str, list[Any]]:
    details: dict[str, list[Any]] = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
    }
    pages = iam.get_paginator("get_account_authorization_details").paginate(
        Filter=["User", "Group", "Role", "LocalManagedPolicy"]
    )
    for page in pages:
        for key, items in details.items():
            items.extend(page.get(key, []))
    return details


def _analyzers(session: boto3.Session, region: str) -> list[dict[str, str]]:
    client = session.client("accessanalyzer", region_name=region, config=CLIENT_CONFIG)
    return [
        {"name": item["name"], "type": item["type"], "status": item["status"]}
        for page in client.get_paginator("list_analyzers").paginate()
        for item in page["analyzers"]
    ]
