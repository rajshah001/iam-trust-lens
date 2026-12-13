"""Privilege-escalation verb detection for AWS IAM users and roles (ITL0005)."""

from __future__ import annotations

from dataclasses import dataclass

from iam_trust_lens.model import AuthzDataset, ConditionalSkip, PolicyDocument, Principal, Statement

SINGLE_ACTION_ESCALATION_VERBS: tuple[str, ...] = (
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:AddUserToGroup",
    "iam:UpdateAssumeRolePolicy",
)

PASS_ROLE_VERB = "iam:PassRole"
PASS_ROLE_PARTNERS: tuple[str, ...] = (
    "lambda:CreateFunction",
    "ec2:RunInstances",
    "ecs:RunTask",
)

ALL_TRACKED_VERBS: tuple[str, ...] = (
    *SINGLE_ACTION_ESCALATION_VERBS,
    PASS_ROLE_VERB,
    *PASS_ROLE_PARTNERS,
)


@dataclass(frozen=True)
class EscalationAssessment:
    """Escalation capability summary for a single IAM user or role."""

    entity_arn: str
    entity_name: str
    entity_type: str  # "user" | "role"
    account_id: str | None
    source_file: str
    single_verbs: tuple[str, ...]
    compound_pairs: tuple[tuple[str, str], ...]
    source_policies: tuple[str, ...]
    via_groups: tuple[str, ...]
    conditional_skips: tuple[ConditionalSkip, ...]

    @property
    def is_escalation_capable(self) -> bool:
        return bool(self.single_verbs or self.compound_pairs)

    @property
    def summary_verbs(self) -> list[str]:
        items = list(self.single_verbs)
        for first, second in self.compound_pairs:
            items.append(f"{first} + {second}")
        return items


def _matched_verbs(statement: Statement, verbs: tuple[str, ...]) -> list[str]:
    return [verb for verb in verbs if statement.allows_action(verb)]


def evaluate_entity_escalation(
    *,
    entity_arn: str,
    entity_name: str,
    entity_type: str,
    account_id: str | None,
    source_file: str,
    policy_sources: list[tuple[PolicyDocument, str | None]],
) -> EscalationAssessment:
    """Evaluate all effective policies of a user or role for ITL0005 escalation capability.

    `policy_sources` is a list of `(PolicyDocument, via_group_name_or_None)` tuples.
    """
    unconditional_allows: dict[str, set[str]] = {}  # verb -> set of policy labels
    unconditional_via_groups: dict[str, set[str]] = {}  # verb -> set of group names
    unconditional_denies: set[str] = set()
    conditional_matches: list[tuple[Statement, str, str | None, list[str]]] = []

    for policy, via_group in policy_sources:
        policy_label = policy.name or policy.arn or "inline-policy"
        for stmt in policy.statements:
            if not stmt.has_wildcard_resource:
                continue

            if stmt.is_deny and not stmt.has_condition:
                for verb in _matched_verbs(stmt, ALL_TRACKED_VERBS):
                    unconditional_denies.add(verb)
                continue

            if not stmt.is_allow:
                continue

            matched = _matched_verbs(stmt, ALL_TRACKED_VERBS)
            if not matched:
                continue

            if stmt.has_condition:
                conditional_matches.append((stmt, policy_label, via_group, matched))
                continue

            for verb in matched:
                unconditional_allows.setdefault(verb, set()).add(policy_label)
                if via_group:
                    unconditional_via_groups.setdefault(verb, set()).add(via_group)

    # Remove verbs explicitly denied unconditionally with Resource: *.
    effective_allows = {
        verb: policies
        for verb, policies in unconditional_allows.items()
        if verb not in unconditional_denies
    }

    single_verbs = tuple(v for v in SINGLE_ACTION_ESCALATION_VERBS if v in effective_allows)

    compound_pairs: list[tuple[str, str]] = []
    if PASS_ROLE_VERB in effective_allows:
        for partner in PASS_ROLE_PARTNERS:
            if partner in effective_allows:
                compound_pairs.append((PASS_ROLE_VERB, partner))

    # Collect policies and groups that actually contributed to active escalation verbs.
    contributing_verbs: set[str] = set(single_verbs)
    for first, second in compound_pairs:
        contributing_verbs.add(first)
        contributing_verbs.add(second)

    contributing_policies: set[str] = set()
    contributing_groups: set[str] = set()
    for verb in contributing_verbs:
        contributing_policies.update(effective_allows.get(verb, set()))
        contributing_groups.update(unconditional_via_groups.get(verb, set()))

    # Determine whether entity has PassRole anywhere (conditional or unconditional) to avoid
    # noisy skip notes on standalone conditional compute launch permissions without PassRole.
    has_any_pass_role = (PASS_ROLE_VERB in effective_allows) or any(
        PASS_ROLE_VERB in matched for _, _, _, matched in conditional_matches
    )

    conditional_skips: list[ConditionalSkip] = []
    for stmt, policy_label, via_group, matched in conditional_matches:
        relevant_verbs: list[str] = []
        for verb in matched:
            is_direct = verb in SINGLE_ACTION_ESCALATION_VERBS or verb == PASS_ROLE_VERB
            is_partner = verb in PASS_ROLE_PARTNERS and has_any_pass_role
            if is_direct or is_partner:
                relevant_verbs.append(verb)
        if not relevant_verbs:
            continue
        conditional_skips.append(
            ConditionalSkip(
                entity_arn=entity_arn,
                entity_name=entity_name,
                entity_type=entity_type,
                policy_name=policy_label,
                statement_sid=stmt.sid,
                verbs=tuple(relevant_verbs),
                condition_keys=tuple(stmt.condition_keys()),
                via_group=via_group,
                source_file=stmt.source_file or source_file,
            )
        )

    return EscalationAssessment(
        entity_arn=entity_arn,
        entity_name=entity_name,
        entity_type=entity_type,
        account_id=account_id,
        source_file=source_file,
        single_verbs=single_verbs,
        compound_pairs=tuple(compound_pairs),
        source_policies=tuple(sorted(contributing_policies)),
        via_groups=tuple(sorted(contributing_groups)),
        conditional_skips=tuple(conditional_skips),
    )


def assess_all_escalations(
    dataset: AuthzDataset,
) -> tuple[dict[str, EscalationAssessment], list[ConditionalSkip]]:
    """Evaluate all users (including inherited group policies) and roles in `dataset`."""
    groups_by_acct_name: dict[tuple[str | None, str], Principal] = {}
    groups_by_name: dict[str, Principal] = {}
    for group in dataset.groups:
        groups_by_acct_name[(group.account_id, group.name)] = group
        groups_by_name.setdefault(group.name, group)

    assessments: dict[str, EscalationAssessment] = {}
    all_skips: list[ConditionalSkip] = []

    for user in dataset.users:
        policy_sources: list[tuple[PolicyDocument, str | None]] = [
            (doc, None) for doc in user.all_policies()
        ]
        for group_name in user.groups:
            group = groups_by_acct_name.get((user.account_id, group_name)) or groups_by_name.get(
                group_name
            )
            if group is not None:
                for doc in group.all_policies():
                    policy_sources.append((doc, group.name))

        assessment = evaluate_entity_escalation(
            entity_arn=user.arn or user.id,
            entity_name=user.name,
            entity_type="user",
            account_id=user.account_id,
            source_file=user.source_file,
            policy_sources=policy_sources,
        )
        assessments[assessment.entity_arn] = assessment
        all_skips.extend(assessment.conditional_skips)

    for role in dataset.roles:
        policy_sources = [(doc, None) for doc in role.all_policies()]
        assessment = evaluate_entity_escalation(
            entity_arn=role.arn,
            entity_name=role.name,
            entity_type="role",
            account_id=role.account_id,
            source_file=role.source_file,
            policy_sources=policy_sources,
        )
        assessments[assessment.entity_arn] = assessment
        all_skips.extend(assessment.conditional_skips)

    return assessments, all_skips
