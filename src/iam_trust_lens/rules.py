"""Security rules engine (ITL0001-ITL0007) for offline AWS IAM trust analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from iam_trust_lens.escalation import EscalationAssessment, assess_all_escalations
from iam_trust_lens.graph import TrustGraph, build_trust_graph
from iam_trust_lens.model import (
    AuthzDataset,
    Finding,
    Role,
    RuleMetadata,
    ScanResult,
    Severity,
    Statement,
    extract_account_id,
    is_account_root_principal,
)

CONFUSED_DEPUTY_KEYS = frozenset({"sts:externalid", "aws:principalorgid", "aws:sourceaccount"})

RULES_CATALOG: dict[str, RuleMetadata] = {
    "ITL0001": RuleMetadata(
        rule_id="ITL0001",
        severity=Severity.HIGH,
        title="Wildcard or account-root trust principal",
        rationale=(
            "A trust policy with Principal '*' or an AWS account ':root' delegates role "
            "assumption to any principal in the world or any principal in that account whose "
            "identity policy allows sts:AssumeRole, removing least-privilege scoping at the "
            "trust boundary."
        ),
        remediation=(
            "Replace '*' or ':root' with explicit IAM role or user ARNs, and pair cross-account "
            "trusts with aws:PrincipalOrgID or sts:ExternalId conditions."
        ),
    ),
    "ITL0002": RuleMetadata(
        rule_id="ITL0002",
        severity=Severity.HIGH,
        title="Unguarded cross-account trust (confused-deputy risk)",
        rationale=(
            "Trusting an external AWS account outside the trusted organization set without "
            "sts:ExternalId, aws:PrincipalOrgID, or aws:SourceAccount exposes the role to "
            "cross-account confused-deputy attacks."
        ),
        remediation=(
            "Require an unguessable sts:ExternalId condition for third-party trusts, restrict "
            "internal org trusts with aws:PrincipalOrgID / aws:SourceAccount, or pass known "
            "organization account IDs via --trusted-account / --org-accounts-file."
        ),
    ),
    "ITL0003": RuleMetadata(
        rule_id="ITL0003",
        severity=Severity.MEDIUM,
        title="Overly broad or unconditioned federated trust (SAML/OIDC)",
        rationale=(
            "A SAML or OIDC federated trust policy with a wildcard subject/audience or no "
            "subject/audience condition allows unintended external identities or repositories "
            "to assume the role."
        ),
        remediation=(
            "Scope OIDC trusts with exact StringEquals conditions on both ':aud' and ':sub' "
            "(for example, an exact repo/branch or service account), and scope SAML trusts "
            "with exact SAML:aud (and SAML:sub where supported) without wildcards."
        ),
    ),
    "ITL0004": RuleMetadata(
        rule_id="ITL0004",
        severity=Severity.MEDIUM,
        title="Suspicious or non-AWS service principal domain",
        rationale=(
            "Legitimate AWS service principals end in '.amazonaws.com' or '.amazon.com'. "
            "Unexpected domains indicate a typo or potential service impersonation risk."
        ),
        remediation=(
            "Verify the service principal name against official AWS documentation and ensure "
            "it ends with '.amazonaws.com' or '.amazon.com'."
        ),
    ),
    "ITL0005": RuleMetadata(
        rule_id="ITL0005",
        severity=Severity.HIGH,
        title="Unconditional privilege-escalation permission on Resource '*'",
        rationale=(
            "Granting unconditional Allow on Resource '*' for IAM privilege-escalation verbs "
            "(or iam:PassRole combined with lambda:CreateFunction, ec2:RunInstances, or "
            "ecs:RunTask) allows the principal to elevate privileges to administrator."
        ),
        remediation=(
            "Scope Resource ARNs to specific targets, attach a PermissionsBoundary, remove "
            "unnecessary IAM/PassRole permissions, or enforce restrictive Condition blocks "
            "(such as iam:PassedToService or aws:ResourceTag)."
        ),
    ),
    "ITL0006": RuleMetadata(
        rule_id="ITL0006",
        severity=Severity.CRITICAL,
        title="External trust path to privilege escalation",
        rationale=(
            "Combining an overly broad external trust (ITL0001, ITL0002, or ITL0003) with an "
            "escalation-capable role (ITL0005, directly or via chained assumption/group path) "
            "creates a direct external path to account takeover."
        ),
        remediation=(
            "Immediately break the escalation path: tighten the role's trust policy (scope "
            "principals and enforce ExternalId/OrgID/exact OIDC sub) AND remove unconditional "
            "wildcard escalation verbs from the role and any roles it can assume."
        ),
    ),
    "ITL0007": RuleMetadata(
        rule_id="ITL0007",
        severity=Severity.LOW,
        title="Stale or never-used externally trusted role",
        rationale=(
            "Roles carrying external trusts that have never been used or have been dormant "
            "beyond the configured inactivity window expand attack surface unnecessarily."
        ),
        remediation=(
            "Audit whether this external integration is still required. Decommission the role "
            "or remove its external trust statements if unused."
        ),
    ),
}


def list_rules() -> list[RuleMetadata]:
    """Return all rules in deterministic rule_id order."""
    return [RULES_CATALOG[rule_id] for rule_id in sorted(RULES_CATALOG)]


def _is_negated_or_null_operator(operator: str) -> bool:
    op = operator.lower()
    if op == "null" or op.endswith(":null"):
        return True
    return "not" in op


def _has_confused_deputy_guard(stmt: Statement) -> bool:
    """Return True if statement carries a valid ExternalId, PrincipalOrgID, or SourceAccount."""
    for operator, key_map in stmt.conditions.items():
        if _is_negated_or_null_operator(operator):
            continue
        is_like_op = "like" in operator.lower()
        for cond_key, values in key_map.items():
            if cond_key.lower() not in CONFUSED_DEPUTY_KEYS:
                continue
            valid_vals = [v.strip() for v in values if v.strip()]
            if not valid_vals:
                continue
            if any(v == "*" for v in valid_vals):
                continue
            if is_like_op and any("*" in v or "?" in v for v in valid_vals):
                continue
            return True
    return False


def _is_valid_aws_service_principal(service_name: str) -> bool:
    """Return True iff service_name has a non-empty .amazonaws.com or .amazon.com subdomain."""
    svc = service_name.strip().lower()
    if not svc or "*" in svc or " " in svc or svc.startswith("."):
        return False
    for suffix in (".amazonaws.com", ".amazon.com"):
        if svc.endswith(suffix) and len(svc) > len(suffix):
            prefix = svc[: -len(suffix)]
            if prefix and not prefix.endswith("."):
                return True
    return False


def _is_saml_provider(provider: str) -> bool:
    lowered = provider.lower()
    return ":saml-provider/" in lowered or lowered.startswith("saml:")


def _evaluate_federated_conditions(
    stmt: Statement, provider: str
) -> tuple[list[str], dict[str, list[str]]]:
    """Check federated statement conditions for missing or wildcard subject/audience."""
    sub_values: list[str] = []
    aud_values: list[str] = []

    for operator, key_map in stmt.conditions.items():
        if _is_negated_or_null_operator(operator):
            continue
        for cond_key, values in key_map.items():
            key_lower = cond_key.lower()
            clean_vals = [v.strip() for v in values if v.strip()]
            if not clean_vals:
                continue
            if key_lower == "sub" or key_lower.endswith(":sub"):
                sub_values.extend(clean_vals)
            elif key_lower in {"aud", "app_id"} or key_lower.endswith((":aud", ":app_id")):
                aud_values.extend(clean_vals)

    reasons: list[str] = []
    if not sub_values and not aud_values:
        reasons.append("no subject (:sub) or audience (:aud) condition present")
    else:
        wildcard_subs = [v for v in sub_values if "*" in v]
        wildcard_auds = [v for v in aud_values if "*" in v]
        if wildcard_subs:
            reasons.append(f"wildcard subject condition ({', '.join(wildcard_subs)})")
        if wildcard_auds:
            reasons.append(f"wildcard audience condition ({', '.join(wildcard_auds)})")
        if not _is_saml_provider(provider) and not sub_values and aud_values:
            reasons.append(
                "OIDC federated trust restricts only audience (:aud) without a subject (:sub) "
                "condition"
            )

    details = {"sub_values": sub_values, "aud_values": aud_values}
    return reasons, details


def _role_external_trust_principals(role: Role) -> list[str]:
    """Return external principals (wildcard, cross-account AWS, or Federated) allowed by role."""
    externals: list[str] = []
    for stmt in role.trust_statements:
        if not stmt.grants_assume_role():
            continue
        for ptype, principals in stmt.principals.items():
            ptype_lower = ptype.lower()
            for principal in principals:
                if ptype == "*" or principal == "*":
                    externals.append("*")
                elif ptype_lower == "federated":
                    externals.append(principal)
                elif ptype_lower == "aws":
                    acct = extract_account_id(principal)
                    if acct is not None and (role.account_id is None or acct != role.account_id):
                        externals.append(principal)
    return list(dict.fromkeys(externals))


def _make_finding(
    rule_id: str,
    *,
    message: str,
    resource_arn: str,
    resource_name: str,
    resource_type: str,
    account_id: str | None,
    source_file: str,
    principal: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> Finding:
    meta = RULES_CATALOG[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        severity=meta.severity,
        title=meta.title,
        message=message,
        rationale=meta.rationale,
        remediation=meta.remediation,
        resource_arn=resource_arn,
        resource_name=resource_name,
        resource_type=resource_type,
        account_id=account_id,
        source_file=source_file,
        principal=principal,
        evidence=evidence or {},
    )


def _format_node_path(graph: TrustGraph, node_ids: list[str]) -> str:
    parts: list[str] = []
    for nid in node_ids:
        node = graph.nodes.get(nid)
        if node is None:
            parts.append(nid)
        elif node.kind in {"user", "group", "role"}:
            parts.append(f"{node.kind}/{node.label}")
        else:
            parts.append(node.label)
    return " -> ".join(parts)


def analyze(
    dataset: AuthzDataset,
    *,
    trusted_accounts: set[str] | None = None,
    unused_days: int = 90,
    now: datetime | None = None,
) -> ScanResult:
    """Run all rules (ITL0001-ITL0007) and build the trust graph for `dataset`."""
    trusted = set(trusted_accounts or ())
    ref_now = now or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)

    graph = build_trust_graph(dataset)
    assessments, conditional_skips = assess_all_escalations(dataset)

    findings: list[Finding] = []
    seen_finding_keys: set[tuple[str, str, str | None, str | None]] = set()

    # Track external trust findings (ITL0001/ITL0002/ITL0003) per role for ITL0006.
    external_trust_findings_by_role: dict[str, list[Finding]] = {}

    def record_finding(finding: Finding, *, dedup_extra: str | None = None) -> None:
        key = (finding.rule_id, finding.resource_arn, finding.principal, dedup_extra)
        if key in seen_finding_keys:
            return
        seen_finding_keys.add(key)
        findings.append(finding)

    # 1. Emit ITL0005 for all escalation-capable users and roles.
    for assessment in assessments.values():
        if not assessment.is_escalation_capable:
            continue
        verbs_str = ", ".join(assessment.summary_verbs)
        via_clause = (
            f" (inherited via group(s): {', '.join(assessment.via_groups)})"
            if assessment.via_groups
            else ""
        )
        msg = (
            f"{assessment.entity_type.capitalize()} '{assessment.entity_name}' has unconditional "
            f"Allow on Resource '*' for escalation verb(s): {verbs_str}{via_clause}."
        )
        record_finding(
            _make_finding(
                "ITL0005",
                message=msg,
                resource_arn=assessment.entity_arn,
                resource_name=assessment.entity_name,
                resource_type=assessment.entity_type,
                account_id=assessment.account_id,
                source_file=assessment.source_file,
                evidence={
                    "single_verbs": list(assessment.single_verbs),
                    "compound_pairs": [list(p) for p in assessment.compound_pairs],
                    "policies": list(assessment.source_policies),
                    "via_groups": list(assessment.via_groups),
                },
            )
        )

    # 2. Evaluate trust-policy rules (ITL0001, ITL0002, ITL0003, ITL0004, ITL0007) per role.
    for role in dataset.roles:
        resource_type = "trust_policy" if role.is_static_trust_policy else "role"

        for stmt in role.trust_statements:
            if not stmt.grants_assume_role():
                continue

            for ptype, principals in stmt.principals.items():
                ptype_lower = ptype.lower()
                for principal in principals:
                    # ITL0001: Principal is '*' or an account root.
                    if ptype == "*" or principal == "*":
                        finding = _make_finding(
                            "ITL0001",
                            message=(
                                f"Role '{role.name}' trust policy allows wildcard Principal '*'."
                            ),
                            resource_arn=role.arn,
                            resource_name=role.name,
                            resource_type=resource_type,
                            account_id=role.account_id,
                            source_file=role.source_file,
                            principal="*",
                            evidence={
                                "reason": "wildcard_principal",
                                "principal_type": ptype,
                                "statement_sid": stmt.sid,
                                "is_external": True,
                            },
                        )
                        record_finding(finding, dedup_extra=stmt.sid)
                        external_trust_findings_by_role.setdefault(role.arn, []).append(finding)
                        continue

                    if ptype_lower == "aws":
                        principal_acct = extract_account_id(principal)
                        is_external_acct = (role.account_id is None) or (
                            principal_acct is not None and principal_acct != role.account_id
                        )

                        # ITL0001: Account root trust.
                        if is_account_root_principal(principal):
                            scope = "external account" if is_external_acct else "same-account"
                            finding = _make_finding(
                                "ITL0001",
                                message=(
                                    f"Role '{role.name}' trust policy grants assumption to "
                                    f"{scope} root '{principal}'."
                                ),
                                resource_arn=role.arn,
                                resource_name=role.name,
                                resource_type=resource_type,
                                account_id=role.account_id,
                                source_file=role.source_file,
                                principal=principal,
                                evidence={
                                    "reason": "account_root",
                                    "principal_account_id": principal_acct,
                                    "statement_sid": stmt.sid,
                                    "is_external": is_external_acct,
                                },
                            )
                            record_finding(finding, dedup_extra=stmt.sid)
                            if is_external_acct:
                                external_trust_findings_by_role.setdefault(role.arn, []).append(
                                    finding
                                )

                        # ITL0002: Untrusted external account without confused-deputy guard.
                        if (
                            principal_acct is not None
                            and principal_acct != role.account_id
                            and principal_acct not in trusted
                            and not _has_confused_deputy_guard(stmt)
                        ):
                            finding = _make_finding(
                                "ITL0002",
                                message=(
                                    f"Role '{role.name}' trusts untrusted external account "
                                    f"'{principal_acct}' (principal '{principal}') without "
                                    "sts:ExternalId, aws:PrincipalOrgID, or aws:SourceAccount."
                                ),
                                resource_arn=role.arn,
                                resource_name=role.name,
                                resource_type=resource_type,
                                account_id=role.account_id,
                                source_file=role.source_file,
                                principal=principal,
                                evidence={
                                    "external_account_id": principal_acct,
                                    "condition_keys": stmt.condition_keys(),
                                    "statement_sid": stmt.sid,
                                    "is_external": True,
                                },
                            )
                            record_finding(finding, dedup_extra=stmt.sid)
                            external_trust_findings_by_role.setdefault(role.arn, []).append(finding)

                    elif ptype_lower == "federated":
                        reasons, cond_details = _evaluate_federated_conditions(stmt, principal)
                        if reasons:
                            finding = _make_finding(
                                "ITL0003",
                                message=(
                                    f"Role '{role.name}' federated trust for '{principal}' is "
                                    f"overly broad: {'; '.join(reasons)}."
                                ),
                                resource_arn=role.arn,
                                resource_name=role.name,
                                resource_type=resource_type,
                                account_id=role.account_id,
                                source_file=role.source_file,
                                principal=principal,
                                evidence={
                                    "provider": principal,
                                    "reasons": reasons,
                                    "sub_values": cond_details["sub_values"],
                                    "aud_values": cond_details["aud_values"],
                                    "statement_sid": stmt.sid,
                                    "is_external": True,
                                },
                            )
                            record_finding(finding, dedup_extra=stmt.sid)
                            external_trust_findings_by_role.setdefault(role.arn, []).append(finding)

                    elif ptype_lower == "service" and not _is_valid_aws_service_principal(
                        principal
                    ):
                        finding = _make_finding(
                            "ITL0004",
                            message=(
                                f"Role '{role.name}' trusts service principal '{principal}' "
                                "which does not end in '.amazonaws.com' or '.amazon.com'."
                            ),
                            resource_arn=role.arn,
                            resource_name=role.name,
                            resource_type=resource_type,
                            account_id=role.account_id,
                            source_file=role.source_file,
                            principal=principal,
                            evidence={
                                "service_principal": principal,
                                "statement_sid": stmt.sid,
                            },
                        )
                        record_finding(finding, dedup_extra=stmt.sid)

        # ITL0007: Stale or never-used role carrying an external trust.
        external_principals = _role_external_trust_principals(role)
        if role.has_last_used_metadata and external_principals:
            if role.last_used_date is None:
                record_finding(
                    _make_finding(
                        "ITL0007",
                        message=(
                            f"Role '{role.name}' carries an external trust "
                            f"({', '.join(external_principals)}) and has never been used "
                            "(RoleLastUsed empty)."
                        ),
                        resource_arn=role.arn,
                        resource_name=role.name,
                        resource_type=resource_type,
                        account_id=role.account_id,
                        source_file=role.source_file,
                        principal=external_principals[0],
                        evidence={
                            "last_used_date": None,
                            "unused_days_threshold": unused_days,
                            "external_principals": external_principals,
                        },
                    )
                )
            else:
                age_days = (ref_now - role.last_used_date).total_seconds() / 86400.0
                if age_days > unused_days:
                    whole_days = int(age_days)
                    last_used_iso = role.last_used_date.date().isoformat()
                    record_finding(
                        _make_finding(
                            "ITL0007",
                            message=(
                                f"Role '{role.name}' carries an external trust "
                                f"({', '.join(external_principals)}) and was last used "
                                f"{whole_days} days ago on {last_used_iso} "
                                f"(threshold: {unused_days} days)."
                            ),
                            resource_arn=role.arn,
                            resource_name=role.name,
                            resource_type=resource_type,
                            account_id=role.account_id,
                            source_file=role.source_file,
                            principal=external_principals[0],
                            evidence={
                                "last_used_date": role.last_used_date.isoformat(),
                                "days_unused": whole_days,
                                "unused_days_threshold": unused_days,
                                "external_principals": external_principals,
                            },
                        )
                    )

    # 3. Composite ITL0006: external trust (ITL0001/ITL0002/ITL0003) + escalation (ITL0005).
    for role in dataset.roles:
        ext_findings = external_trust_findings_by_role.get(role.arn)
        if not ext_findings:
            continue

        direct_assessment: EscalationAssessment | None = assessments.get(role.arn)
        direct_capable = bool(direct_assessment and direct_assessment.is_escalation_capable)

        # Check multi-hop role chaining to an escalation-capable role.
        chained_targets: list[tuple[str, list[str], EscalationAssessment]] = []
        reachable = graph.find_reachable_roles(role.arn)
        for target_arn, chain_path in sorted(reachable.items()):
            target_assessment = assessments.get(target_arn)
            if target_assessment and target_assessment.is_escalation_capable:
                chained_targets.append((target_arn, chain_path, target_assessment))

        if not direct_capable and not chained_targets:
            continue

        trust_rule_ids = sorted({f.rule_id for f in ext_findings})
        ext_principals = list(dict.fromkeys(f.principal for f in ext_findings if f.principal))

        # Trace inbound graph paths (capturing cross-account user -> group -> role paths).
        inbound_paths = graph.find_inbound_paths(role.arn)
        formatted_inbound = [_format_node_path(graph, p) for p in inbound_paths[:5]]
        group_paths = [
            _format_node_path(graph, p)
            for p in inbound_paths
            if any(graph.nodes.get(nid) and graph.nodes[nid].kind == "group" for nid in p)
        ]

        escalation_verbs: list[str] = []
        if direct_capable and direct_assessment is not None:
            escalation_verbs.extend(direct_assessment.summary_verbs)
        chained_desc: list[str] = []
        for _target_arn, chain_path, target_assessment in chained_targets:
            chained_desc.append(
                f"{_format_node_path(graph, chain_path)} "
                f"({', '.join(target_assessment.summary_verbs)})"
            )
            for v in target_assessment.summary_verbs:
                if v not in escalation_verbs:
                    escalation_verbs.append(v)

        path_clause = ""
        if group_paths:
            path_clause = f" Reachable via group path(s): {'; '.join(group_paths[:3])}."
        elif chained_desc:
            path_clause = f" Chained escalation path(s): {'; '.join(chained_desc[:3])}."

        msg = (
            f"Role '{role.name}' is externally assumable ({', '.join(trust_rule_ids)} via "
            f"{', '.join(ext_principals)}) and leads to privilege escalation "
            f"({', '.join(escalation_verbs)}).{path_clause}"
        )
        record_finding(
            _make_finding(
                "ITL0006",
                message=msg,
                resource_arn=role.arn,
                resource_name=role.name,
                resource_type="trust_policy" if role.is_static_trust_policy else "role",
                account_id=role.account_id,
                source_file=role.source_file,
                principal=ext_principals[0] if ext_principals else None,
                evidence={
                    "trust_rules": trust_rule_ids,
                    "external_principals": ext_principals,
                    "escalation_verbs": escalation_verbs,
                    "direct_escalation": direct_capable,
                    "chained_escalation_paths": chained_desc,
                    "inbound_paths": formatted_inbound,
                    "group_paths": group_paths,
                },
            )
        )

    # 4. Also check external-account users inheriting escalation through group membership
    #    who can assume roles or represent cross-account paths — annotate graph nodes cleanly.
    findings_by_resource: dict[str, list[str]] = {}
    max_sev_by_resource: dict[str, Severity] = {}
    for finding in findings:
        findings_by_resource.setdefault(finding.resource_arn, [])
        if finding.rule_id not in findings_by_resource[finding.resource_arn]:
            findings_by_resource[finding.resource_arn].append(finding.rule_id)
        prev = max_sev_by_resource.get(finding.resource_arn)
        if prev is None or finding.severity.rank > prev.rank:
            max_sev_by_resource[finding.resource_arn] = finding.severity

    for node_id, node in graph.nodes.items():
        if node_id in findings_by_resource:
            node.metadata["finding_ids"] = sorted(findings_by_resource[node_id])
            node.metadata["max_severity"] = max_sev_by_resource[node_id].value
        assessment = assessments.get(node_id)
        if assessment and assessment.is_escalation_capable:
            node.metadata["escalation_capable"] = True
        if node_id in external_trust_findings_by_role:
            node.metadata["has_risky_external_trust"] = True

    # Sort deterministically: highest severity first, then rule ID, resource, principal.
    findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.resource_arn, f.principal or "", f.message)
    )
    conditional_skips.sort(
        key=lambda s: (s.entity_arn, s.policy_name, s.statement_sid or "", s.verbs)
    )

    return ScanResult(
        dataset=dataset,
        graph=graph,
        findings=findings,
        conditional_skips=conditional_skips,
        trusted_accounts=trusted,
        unused_days=unused_days,
    )
