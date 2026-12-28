"""Assess a snapshot. This module makes no AWS calls."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from academy_common import Finding, Severity, Status
from iam_assessment import policy

ROOT = "<root_account>"
ADMIN_POLICY = re.compile(r"^arn:[^:]*:iam::aws:policy/AdministratorAccess$")
OIDC_PROVIDER = re.compile(r"^arn:[^:]*:iam::\d{12}:oidc-provider/(?P<url>.+)$")
ACCOUNT_IN_ARN = re.compile(r"^arn:[^:]*:(?:iam|sts)::(\d{12}):")
GITHUB = "token.actions.githubusercontent.com"
EXTERNAL_ANALYZERS = {"ACCOUNT", "ORGANIZATION"}
GUARD_KEYS = ("sts:ExternalId", "aws:PrincipalOrgID", "aws:PrincipalArn")


class SnapshotError(ValueError):
    """The snapshot is not in the expected form."""


@dataclass(frozen=True)
class Settings:
    """Defaults follow Security Hub controls IAM.3 (90 days) and IAM.22 (45 days)."""

    max_key_age_days: int = 90
    max_unused_days: int = 45


@dataclass(frozen=True)
class Check:
    check_id: str
    title: str
    severity: Severity
    remediation: str
    source: str
    run: Callable[[Context], Iterator[Finding]]


@dataclass(frozen=True)
class Context:
    check: Check
    data: Any
    account_id: str
    now: datetime
    settings: Settings

    def result(
        self,
        status: Status,
        resource: str,
        description: str,
        *,
        severity: Severity | None = None,
        **evidence: Any,
    ) -> Finding:
        failed = status is Status.FAIL
        return Finding(
            check_id=self.check.check_id,
            title=self.check.title,
            status=status,
            severity=severity or self.check.severity,
            resource=resource,
            description=description,
            remediation=self.check.remediation if failed else "",
            evidence=evidence,
        )

    def verdict(
        self, bad: bool, resource: str, when_bad: str, when_good: str, **ev: Any
    ) -> Finding:
        if bad:
            return self.result(Status.FAIL, resource, when_bad, **ev)
        return self.result(Status.PASS, resource, when_good, **ev)


def assess(snapshot: dict[str, Any], settings: Settings | None = None) -> list[Finding]:
    """Run every check. A check whose source is missing is NOT_ASSESSED."""
    try:
        now = datetime.fromisoformat(snapshot["collected_at"])
        account_id = str(snapshot["account_id"])
        sources = dict(snapshot["sources"])
        sources["access_analyzer"] = {"ok": True, "data": snapshot["access_analyzer"]}
    except (KeyError, TypeError, ValueError) as error:
        raise SnapshotError(f"not a valid IAM snapshot: {error!r}") from error
    if now.tzinfo is None:
        raise SnapshotError("collected_at needs a time zone")

    findings: list[Finding] = []
    for check in CHECKS:
        source = sources.get(check.source, {"ok": False, "error": "MissingSource"})
        context = Context(check, source.get("data"), account_id, now, settings or Settings())
        account = f"account/{account_id}"
        if not source.get("ok"):
            reason = source.get("error", "Unknown")
            findings.append(
                context.result(
                    Status.NOT_ASSESSED,
                    account,
                    f"Could not read {check.source}: {reason}.",
                )
            )
            continue
        try:
            results = list(check.run(context))
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            # Malformed data in one check must not hide the others or look clean.
            results = [
                context.result(Status.ERROR, account, f"Unexpected data: {type(error).__name__}.")
            ]
        findings += results or [
            context.result(Status.PASS, account, "There is nothing for this check to review.")
        ]
    return findings


# --- Root user and credentials ------------------------------------------------


def _root_mfa(ctx: Context) -> Iterator[Finding]:
    resource = f"account/{ctx.account_id}/root"
    if ctx.data.get("AccountPasswordPresent") == 0 and not ctx.data["AccountAccessKeysPresent"]:
        yield ctx.result(Status.PASS, resource, "The root user has no credentials to protect.")
        return
    yield ctx.verdict(
        not ctx.data["AccountMFAEnabled"],
        resource,
        "The root user has no MFA device.",
        "The root user has MFA.",
    )


def _root_keys(ctx: Context) -> Iterator[Finding]:
    yield ctx.verdict(
        bool(ctx.data["AccountAccessKeysPresent"]),
        f"account/{ctx.account_id}/root",
        "The root user has an access key.",
        "The root user has no access key.",
    )


def _flag(value: str) -> bool:
    return value.lower() == "true"


def _date(value: str | None) -> datetime | None:
    if not value or value in {"N/A", "no_information", "not_supported"}:
        return None
    return datetime.fromisoformat(value)


def _users(ctx: Context) -> Iterator[dict[str, str]]:
    return (row for row in ctx.data["rows"] if row["user"] != ROOT)


def _user_mfa(ctx: Context) -> Iterator[Finding]:
    for row in _users(ctx):
        if _flag(row["password_enabled"]):
            yield ctx.verdict(
                not _flag(row["mfa_active"]),
                row["arn"],
                "This user can sign in to the console without MFA.",
                "This console user has MFA.",
            )


def _key_age(ctx: Context) -> Iterator[Finding]:
    limit = ctx.settings.max_key_age_days
    for row in _users(ctx):
        for slot in ("1", "2"):
            if not _flag(row[f"access_key_{slot}_active"]):
                continue
            resource = f"{row['arn']} (key {slot})"
            created = _date(row[f"access_key_{slot}_last_rotated"])
            if created is None:
                yield ctx.result(Status.ERROR, resource, "This active key has no creation date.")
                continue
            days = (ctx.now - created).days
            yield ctx.verdict(
                days > limit,
                resource,
                f"This key is {days} days old. The limit is {limit}.",
                f"This key is {days} days old.",
                age_days=days,
            )


def _unused(ctx: Context) -> Iterator[Finding]:
    limit = timedelta(days=ctx.settings.max_unused_days)
    for row in _users(ctx):
        credentials = []
        if _flag(row["password_enabled"]):
            credentials.append(("password", "password_last_used", "password_last_changed"))
        credentials += [
            (f"key {n}", f"access_key_{n}_last_used_date", f"access_key_{n}_last_rotated")
            for n in ("1", "2")
            if _flag(row[f"access_key_{n}_active"])
        ]
        for name, used_field, set_field in credentials:
            resource = f"{row['arn']} ({name})"
            used = _date(row[used_field])
            # A credential that was never used is measured from when it was set.
            since = used or _date(row[set_field])
            if since is None:
                yield ctx.result(Status.ERROR, resource, "This credential has no dates.")
                continue
            days = (ctx.now - since).days
            what = f"last used {days} days ago" if used else f"never used in {days} days"
            yield ctx.verdict(
                ctx.now - since >= limit,
                resource,
                f"This credential was {what}. The limit is {limit.days}.",
                f"This credential was {what}.",
                days=days,
            )


# --- Policies -----------------------------------------------------------------


def _documents(ctx: Context) -> Iterator[tuple[str, dict[str, Any]]]:
    """Default versions of customer managed policies, and every inline policy."""
    for item in ctx.data["Policies"]:
        for version in item["PolicyVersionList"]:
            if version["IsDefaultVersion"]:
                yield item["Arn"], version["Document"]
    for kind, inline in (
        ("UserDetailList", "UserPolicyList"),
        ("GroupDetailList", "GroupPolicyList"),
        ("RoleDetailList", "RolePolicyList"),
    ):
        for principal in ctx.data[kind]:
            for item in principal.get(inline, []):
                yield f"{principal['Arn']} (inline {item['PolicyName']})", item["PolicyDocument"]


def _admin_policy(ctx: Context) -> Iterator[Finding]:
    for resource, document in _documents(ctx):
        found = [s for s in policy.allow_statements(document) if policy.is_admin(s)]
        yield ctx.verdict(
            bool(found),
            resource,
            "This policy allows all, or nearly all, actions on every resource.",
            "This policy does not allow every action on every resource.",
            conditional=bool(found) and all("Condition" in s for s in found),
        )


def _escalation(ctx: Context) -> Iterator[Finding]:
    for resource, document in _documents(ctx):
        statements = list(policy.allow_statements(document))
        if any(policy.is_admin(s) for s in statements):
            continue  # Already reported by the administrator policy check.
        open_actions: set[str] = set()
        conditional: set[str] = set()
        for statement in statements:
            target = conditional if statement.get("Condition") else open_actions
            target.update(policy.escalation_actions(statement))
        if open_actions:
            names = ", ".join(sorted(open_actions))
            yield ctx.result(
                Status.FAIL,
                resource,
                f"This policy allows privilege escalation on a broad scope: {names}.",
                actions=sorted(open_actions),
            )
        elif conditional:
            yield ctx.result(
                Status.NOT_ASSESSED,
                resource,
                "Escalation actions are limited by a condition. Review it by hand.",
                actions=sorted(conditional),
            )
        else:
            yield ctx.result(Status.PASS, resource, "No broad escalation action was found.")


def _admin_attached(ctx: Context) -> Iterator[Finding]:
    def is_admin(item: dict[str, Any]) -> bool:
        return any(
            ADMIN_POLICY.match(p["PolicyArn"]) for p in item.get("AttachedManagedPolicies", [])
        )

    groups = {g["GroupName"] for g in ctx.data["GroupDetailList"] if is_admin(g)}
    for user in ctx.data["UserDetailList"]:
        paths = ["directly"] if is_admin(user) else []
        paths += [f"through group {g}" for g in user.get("GroupList", []) if g in groups]
        yield ctx.verdict(
            bool(paths),
            user["Arn"],
            f"This user has AdministratorAccess {' and '.join(paths)}.",
            "This user does not have AdministratorAccess.",
        )
    for role in ctx.data["RoleDetailList"]:
        if is_admin(role):
            yield ctx.result(
                Status.FAIL,
                role["Arn"],
                "This role has AdministratorAccess. Confirm it is an approved admin role.",
                severity=Severity.MEDIUM,
            )


# --- Trust policies -----------------------------------------------------------


def _trusts(ctx: Context) -> Iterator[tuple[str, dict[str, Any]]]:
    for role in ctx.data["RoleDetailList"]:
        if role["Path"].startswith("/aws-service-role/"):
            continue  # AWS owns these trust policies.
        for statement in policy.allow_statements(role["AssumeRolePolicyDocument"]):
            yield role["Arn"], statement


def _external_trust(ctx: Context) -> Iterator[Finding]:
    for arn, statement in _trusts(ctx):
        principal = statement.get("Principal", {})
        names = ["*"] if principal == "*" else policy.as_list(principal.get("AWS"))
        accounts = set()
        for name in names:
            match = ACCOUNT_IN_ARN.match(name)
            accounts.add(match.group(1) if match else name)
        external = sorted(accounts - {ctx.account_id})
        anyone = "*" in accounts or "NotPrincipal" in statement

        if not anyone and not external:
            yield ctx.result(Status.PASS, arn, "No other AWS account is trusted.")
        elif _is_guarded(statement):
            yield ctx.result(
                Status.PASS, arn, "External trust is limited by a condition.", trusted=external
            )
        elif statement.get("Condition"):
            yield ctx.result(
                Status.NOT_ASSESSED,
                arn,
                "External trust has a condition this tool does not judge. Review it by hand.",
                trusted=external,
            )
        elif anyone:
            yield ctx.result(
                Status.FAIL,
                arn,
                "Any AWS principal can assume this role.",
                severity=Severity.CRITICAL,
            )
        else:
            yield ctx.result(
                Status.FAIL,
                arn,
                f"Trusted without a condition: {', '.join(external)}.",
                trusted=external,
            )


def _is_guarded(statement: dict[str, Any]) -> bool:
    """True if a condition ties external access to a known party."""
    for key in GUARD_KEYS:
        values = policy.condition_values(statement, key)
        if key == "aws:PrincipalArn":
            fixed = [ACCOUNT_IN_ARN.match(value) is not None for value in values]
        else:
            fixed = [bool(value) and not set(value) & {"*", "?"} for value in values]
        if fixed and all(fixed):
            return True
    return False


def _oidc_trust(ctx: Context) -> Iterator[Finding]:
    for arn, statement in _trusts(ctx):
        principal = statement.get("Principal", {})
        if not isinstance(principal, dict):
            continue
        for name in policy.as_list(principal.get("Federated")):
            provider = OIDC_PROVIDER.match(name)
            if not provider:
                continue
            url = provider.group("url")
            subjects = policy.condition_values(statement, f"{url}:sub")
            yield ctx.verdict(
                not subjects or not all(_specific_subject(url, s) for s in subjects),
                arn,
                f"The trust for {url} does not limit which workload can use this role.",
                f"The trust for {url} is limited to named workloads.",
                subjects=subjects,
            )


def _specific_subject(url: str, subject: str) -> bool:
    if url == GITHUB:
        # The organisation must be fixed. Otherwise any GitHub user qualifies.
        return re.match(r"^repo:[^*?/]+/", subject) is not None
    return bool(subject) and subject[0] not in "*?"


# --- Monitoring ---------------------------------------------------------------


def _analyzer(ctx: Context) -> Iterator[Finding]:
    for region, source in ctx.data.items():
        resource = f"account/{ctx.account_id}/{region}"
        if not source.get("ok"):
            reason = source.get("error", "Unknown")
            yield ctx.result(
                Status.NOT_ASSESSED, resource, f"Could not list analyzers in {region}: {reason}."
            )
            continue
        active = [
            a["name"]
            for a in source["data"]
            if a["type"] in EXTERNAL_ANALYZERS and a["status"] == "ACTIVE"
        ]
        yield ctx.verdict(
            not active,
            resource,
            f"{region} has no active external access analyzer.",
            f"{region} has an active external access analyzer.",
        )


CHECKS: tuple[Check, ...] = (
    Check(
        "IAM-01",
        "Root user has MFA",
        Severity.CRITICAL,
        "Add MFA to the root user, or remove root credentials from member accounts.",
        "account_summary",
        _root_mfa,
    ),
    Check(
        "IAM-02",
        "Root user has no access key",
        Severity.CRITICAL,
        "Move any workload to a role, then delete the root access key.",
        "account_summary",
        _root_keys,
    ),
    Check(
        "IAM-03",
        "Console users have MFA",
        Severity.HIGH,
        "Require MFA, or replace the user with single sign-on.",
        "credential_report",
        _user_mfa,
    ),
    Check(
        "IAM-04",
        "Access keys are rotated",
        Severity.MEDIUM,
        "Replace the key with a role. If that is not possible, rotate it.",
        "credential_report",
        _key_age,
    ),
    Check(
        "IAM-05",
        "Unused credentials are removed",
        Severity.MEDIUM,
        "Confirm with the owner, deactivate the credential, then delete it.",
        "credential_report",
        _unused,
    ),
    Check(
        "IAM-06",
        "Policies do not grant full administration",
        Severity.HIGH,
        "Replace wildcards with the actions and resources the workload uses.",
        "authorization_details",
        _admin_policy,
    ),
    Check(
        "IAM-07",
        "Administrator access is limited",
        Severity.HIGH,
        "Remove standing administrator access and use an approved, time-limited role.",
        "authorization_details",
        _admin_attached,
    ),
    Check(
        "IAM-08",
        "Policies do not allow privilege escalation",
        Severity.HIGH,
        "Limit the resource ARNs. For iam:PassRole, also set iam:PassedToService.",
        "authorization_details",
        _escalation,
    ),
    Check(
        "IAM-09",
        "Trust in other accounts is controlled",
        Severity.MEDIUM,
        "Confirm the account is approved. Require sts:ExternalId for a third party "
        "or aws:PrincipalOrgID for your organisation.",
        "authorization_details",
        _external_trust,
    ),
    Check(
        "IAM-10",
        "OIDC trust names the workload",
        Severity.HIGH,
        "Add a condition on the provider's sub claim that names the repository or workload.",
        "authorization_details",
        _oidc_trust,
    ),
    Check(
        "IAM-11",
        "External access is monitored",
        Severity.HIGH,
        "Create an external access analyzer in every region you use.",
        "access_analyzer",
        _analyzer,
    ),
)
