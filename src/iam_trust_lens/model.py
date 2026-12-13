"""Core data models and ARN/pattern helpers for iam-trust-lens."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
ARN_RE = re.compile(
    r"^arn:(?P<partition>aws(?:-[a-z0-9-]+)?):(?P<service>[a-z0-9-]+):"
    r"(?P<region>[a-z0-9-]*):(?P<account>[^:]*):(?P<resource>.+)$"
)


class Severity(StrEnum):
    """Finding severity ordered from lowest to highest."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.LOW: "note",
            Severity.MEDIUM: "warning",
            Severity.HIGH: "error",
            Severity.CRITICAL: "error",
        }[self]

    @property
    def sarif_security_severity(self) -> str:
        return {
            Severity.LOW: "3.0",
            Severity.MEDIUM: "5.5",
            Severity.HIGH: "8.0",
            Severity.CRITICAL: "9.5",
        }[self]

    @classmethod
    def from_str(cls, value: str) -> Severity:
        normalized = value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}") from exc


def is_valid_account_id(value: str) -> bool:
    """Return True if value is a 12-digit AWS account ID."""
    return bool(ACCOUNT_ID_RE.match(value.strip()))


def parse_arn(arn: str) -> dict[str, str] | None:
    """Parse an AWS ARN into its components, or return None if invalid."""
    match = ARN_RE.match(arn.strip())
    if not match:
        return None
    return match.groupdict()


def extract_account_id(value: str) -> str | None:
    """Extract a 12-digit AWS account ID from an ARN or bare account ID string."""
    stripped = value.strip()
    if is_valid_account_id(stripped):
        return stripped
    parsed = parse_arn(stripped)
    if parsed and is_valid_account_id(parsed["account"]):
        return parsed["account"]
    return None


def is_account_root_principal(value: str) -> bool:
    """Return True if value designates an AWS account root (bare 12-digit ID or :root ARN)."""
    stripped = value.strip()
    if is_valid_account_id(stripped):
        return True
    parsed = parse_arn(stripped)
    if not parsed:
        return False
    return (
        parsed["service"] == "iam"
        and is_valid_account_id(parsed["account"])
        and parsed["resource"].lower() == "root"
    )


def matches_iam_action(pattern: str, target: str) -> bool:
    """Case-insensitive IAM wildcard matching for actions."""
    return fnmatch.fnmatchcase(target.lower(), pattern.lower())


def matches_iam_resource(pattern: str, target: str) -> bool:
    """Case-sensitive IAM wildcard matching for resource ARNs."""
    if pattern == "*":
        return True
    return fnmatch.fnmatchcase(target, pattern)


@dataclass(frozen=True)
class Statement:
    """Normalized IAM policy statement."""

    effect: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principals: dict[str, tuple[str, ...]] = field(default_factory=dict)
    conditions: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)
    sid: str | None = None
    policy_name: str = ""
    policy_arn: str | None = None
    source_file: str = ""

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    @property
    def is_deny(self) -> bool:
        return self.effect.lower() == "deny"

    @property
    def has_condition(self) -> bool:
        return any(bool(keys) for keys in self.conditions.values())

    @property
    def has_wildcard_resource(self) -> bool:
        if "*" in self.resources:
            return True
        return bool(self.not_resources) and "*" not in self.not_resources

    def allows_action(self, action: str) -> bool:
        """Return True if this statement's Action/NotAction matches `action`."""
        if self.actions:
            return any(matches_iam_action(pat, action) for pat in self.actions)
        if self.not_actions:
            return not any(matches_iam_action(pat, action) for pat in self.not_actions)
        return False

    def grants_assume_role(self) -> bool:
        """Return True if this Allow statement permits an STS role assumption action."""
        if not self.is_allow:
            return False
        assume_actions = (
            "sts:AssumeRole",
            "sts:AssumeRoleWithSAML",
            "sts:AssumeRoleWithWebIdentity",
        )
        return any(self.allows_action(action) for action in assume_actions)

    def condition_keys(self) -> list[str]:
        """Return sorted unique condition keys present on this statement."""
        keys: set[str] = set()
        for key_map in self.conditions.values():
            keys.update(key_map.keys())
        return sorted(keys)


@dataclass(frozen=True)
class PolicyDocument:
    """Normalized inline or managed IAM policy document."""

    name: str
    statements: tuple[Statement, ...]
    arn: str | None = None
    is_managed: bool = False
    version_id: str | None = None
    source_file: str = ""


@dataclass(frozen=True)
class Principal:
    """IAM principal (user, group, or external/service/federated identity)."""

    id: str
    kind: str
    name: str
    account_id: str | None = None
    arn: str | None = None
    path: str = "/"
    groups: tuple[str, ...] = ()
    inline_policies: tuple[PolicyDocument, ...] = ()
    attached_policies: tuple[PolicyDocument, ...] = ()
    unresolved_policy_arns: tuple[str, ...] = ()
    source_file: str = ""

    def all_policies(self) -> tuple[PolicyDocument, ...]:
        return self.inline_policies + self.attached_policies

    def all_statements(self) -> list[Statement]:
        stmts: list[Statement] = []
        for policy in self.all_policies():
            stmts.extend(policy.statements)
        return stmts


@dataclass(frozen=True)
class Role:
    """IAM role with its trust policy, permission policies, and last-used metadata."""

    name: str
    arn: str
    account_id: str | None = None
    path: str = "/"
    trust_statements: tuple[Statement, ...] = ()
    inline_policies: tuple[PolicyDocument, ...] = ()
    attached_policies: tuple[PolicyDocument, ...] = ()
    unresolved_policy_arns: tuple[str, ...] = ()
    last_used_date: datetime | None = None
    last_used_region: str | None = None
    has_last_used_metadata: bool = True
    is_static_trust_policy: bool = False
    source_file: str = ""

    def all_policies(self) -> tuple[PolicyDocument, ...]:
        return self.inline_policies + self.attached_policies

    def all_permission_statements(self) -> list[Statement]:
        stmts: list[Statement] = []
        for policy in self.all_policies():
            stmts.extend(policy.statements)
        return stmts


@dataclass(frozen=True)
class RuleMetadata:
    """Stable rule definition surfaced in CLI, SARIF, and documentation."""

    rule_id: str
    severity: Severity
    title: str
    rationale: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    """Security finding emitted by an analysis rule."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    rationale: str
    remediation: str
    resource_arn: str
    resource_name: str
    resource_type: str
    account_id: str | None = None
    source_file: str = ""
    principal: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "rationale": self.rationale,
            "remediation": self.remediation,
            "resource_arn": self.resource_arn,
            "resource_name": self.resource_name,
            "resource_type": self.resource_type,
            "account_id": self.account_id,
            "source_file": self.source_file,
            "principal": self.principal,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ConditionalSkip:
    """Escalation-capable statement skipped by ITL0005 because a Condition is present."""

    entity_arn: str
    entity_name: str
    entity_type: str
    policy_name: str
    verbs: tuple[str, ...]
    condition_keys: tuple[str, ...]
    statement_sid: str | None = None
    via_group: str | None = None
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_arn": self.entity_arn,
            "entity_name": self.entity_name,
            "entity_type": self.entity_type,
            "policy_name": self.policy_name,
            "statement_sid": self.statement_sid,
            "verbs": list(self.verbs),
            "condition_keys": list(self.condition_keys),
            "via_group": self.via_group,
            "source_file": self.source_file,
            "reason": "Skipped ITL0005 escalation verb(s) because statement has a Condition block",
        }


@dataclass
class AuthzDataset:
    """Combined IAM dataset parsed from one or more offline JSON exports."""

    users: list[Principal] = field(default_factory=list)
    groups: list[Principal] = field(default_factory=list)
    roles: list[Role] = field(default_factory=list)
    managed_policies: dict[str, PolicyDocument] = field(default_factory=dict)
    account_ids: set[str] = field(default_factory=set)
    source_files: list[str] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)

    @property
    def entity_count(self) -> int:
        return len(self.users) + len(self.groups) + len(self.roles)


@dataclass
class ScanResult:
    """Complete result of analyzing an AuthzDataset."""

    dataset: AuthzDataset
    graph: Any  # TrustGraph (avoids circular import)
    findings: list[Finding]
    conditional_skips: list[ConditionalSkip]
    trusted_accounts: set[str] = field(default_factory=set)
    unused_days: int = 90

    def findings_by_severity(self) -> dict[str, int]:
        ordered = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        counts = {sev.value: 0 for sev in ordered}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)
