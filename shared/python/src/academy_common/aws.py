"""Small AWS helpers. Nothing here changes a resource."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

CLIENT_CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 5}, connect_timeout=10, read_timeout=30
)


def session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    return boto3.Session(profile_name=profile, region_name=region)


def error_code(error: Exception) -> str:
    """Return the service error code.

    boto3 does not model every error as a client exception, so compare codes
    instead of catching ``client.exceptions.SomeName``.
    """
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "Unknown"))
    return type(error).__name__


def attempt(call: Callable[[], Any]) -> tuple[Any, str | None]:
    """Run a call and return ``(result, None)`` or ``(None, error code)``."""
    try:
        return call(), None
    except (ClientError, BotoCoreError) as error:
        return None, error_code(error)
