"""Offline tests for all seven rules (ITL0001-ITL0007), composite paths, and fixtures."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from iam_trust_lens.escalation import SINGLE_ACTION_ESCALATION_VERBS
from iam_trust_lens.loader import load_paths
from iam_trust_lens.model import Severity
from iam_trust_lens.rules import analyze

FIXTURES = Path(__file__).parent / "fixtures" / "authz"
FIXED_NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)


def _scan_dict(
    tmp_path: Path,
    payload: dict[str, Any],
    *,
    filename: str = "dump.json",
    trusted_accounts: set[str] | None = None,
    unused_days: int = 90,
    now: datetime = FIXED_NOW,
):
    path = tmp_path / filename
    path.write_text(json.dumps(payload), encoding="utf-8")
    ds = load_paths([path])
    return analyze(ds, trusted_accounts=trusted_accounts, unused_days=unused_days, now=now)


def _role_doc(
    name: str,
    trust_stmt: dict[str, Any],
    *,
    account: str = "111122223333",
    inline_policies: list[dict[str, Any]] | None = None,
    last_used: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::{account}:role/{name}",
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [trust_stmt]},
        "RolePolicyList": inline_policies or [],
        "AttachedManagedPolicies": [],
        "RoleLastUsed": (
            {"LastUsedDate": (FIXED_NOW - timedelta(days=5)).isoformat(), "Region": "us-east-1"}
            if last_used is None
            else last_used
        ),
    }


# --- Fixture-level guarantees ---


def test_clean_fixture_produces_zero_findings() -> None:
    ds = load_paths([FIXTURES / "clean.json"])
    result = analyze(ds)
    assert result.findings == []
    assert len(result.conditional_skips) == 1
    assert result.conditional_skips[0].entity_name == "InternalReleaseWorker"
    assert "iam:PassRole" in result.conditional_skips[0].verbs


def test_risky_fixture_triggers_every_rule_itl0001_through_itl0007() -> None:
    ds = load_paths([FIXTURES / "risky.json"])
    result = analyze(ds, now=FIXED_NOW)
    rule_ids = {f.rule_id for f in result.findings}
    assert rule_ids == {
        "ITL0001",
        "ITL0002",
        "ITL0003",
        "ITL0004",
        "ITL0005",
        "ITL0006",
        "ITL0007",
    }
    assert any(s.entity_name == "ConditionalBuilderRole" for s in result.conditional_skips)


# --- ITL0001: Wildcard or account-root trust principal ---


@pytest.mark.parametrize(
    "principal",
    [
        "*",
        {"AWS": "*"},
        {"AWS": "arn:aws:iam::999988887777:root"},
        {"AWS": "999988887777"},
        {"AWS": "arn:aws:iam::111122223333:root"},
    ],
)
def test_itl0001_positive_cases(tmp_path: Path, principal: Any) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "BroadTrust",
                    {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"},
                )
            ]
        },
        trusted_accounts={"999988887777"},
    )
    itl1 = [f for f in result.findings if f.rule_id == "ITL0001"]
    assert len(itl1) == 1
    assert itl1[0].severity == Severity.HIGH


def test_itl0001_negative_specific_role_arn(tmp_path: Path) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "ScopedTrust",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::111122223333:role/Caller"},
                        "Action": "sts:AssumeRole",
                    },
                )
            ]
        },
    )
    assert [f for f in result.findings if f.rule_id == "ITL0001"] == []


# --- ITL0002: Unguarded cross-account trust ---


def test_itl0002_positive_untrusted_account_no_guard_or_weak_guard(tmp_path: Path) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "UnguardedCrossAcct",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:role/ExternalApp"},
                        "Action": "sts:AssumeRole",
                    },
                ),
                _role_doc(
                    "WildcardExternalId",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::888877776666:role/ExternalApp"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringLike": {"sts:ExternalId": "*"}},
                    },
                ),
            ]
        },
    )
    itl2 = [f for f in result.findings if f.rule_id == "ITL0002"]
    assert len(itl2) == 2
    assert {f.resource_name for f in itl2} == {"UnguardedCrossAcct", "WildcardExternalId"}


@pytest.mark.parametrize(
    ("condition", "trusted"),
    [
        ({"StringEquals": {"sts:ExternalId": "secret-ext-123"}}, set()),
        ({"StringEquals": {"aws:PrincipalOrgID": "o-abcdef1234"}}, set()),
        ({"StringEquals": {"aws:SourceAccount": "999988887777"}}, set()),
        ({}, {"999988887777"}),
    ],
)
def test_itl0002_negative_guarded_or_trusted_account(
    tmp_path: Path, condition: dict[str, Any], trusted: set[str]
) -> None:
    stmt: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::999988887777:role/Partner"},
        "Action": "sts:AssumeRole",
    }
    if condition:
        stmt["Condition"] = condition
    result = _scan_dict(
        tmp_path,
        {"RoleDetailList": [_role_doc("SafeCrossAcct", stmt)]},
        trusted_accounts=trusted,
    )
    assert [f for f in result.findings if f.rule_id == "ITL0002"] == []


# --- ITL0003: Federated trust (SAML/OIDC) ---


@pytest.mark.parametrize(
    ("provider", "condition"),
    [
        ("arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com", {}),
        (
            "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
            {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/*"}},
        ),
        (
            "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
            {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}},
        ),
        (
            "arn:aws:iam::111122223333:saml-provider/CorpIdP",
            {"StringLike": {"SAML:aud": "https://signin.aws.amazon.com/*"}},
        ),
    ],
)
def test_itl0003_positive_cases(tmp_path: Path, provider: str, condition: dict[str, Any]) -> None:
    stmt: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"Federated": provider},
        "Action": "sts:AssumeRoleWithWebIdentity",
    }
    if condition:
        stmt["Condition"] = condition
    result = _scan_dict(tmp_path, {"RoleDetailList": [_role_doc("FedRole", stmt)]})
    itl3 = [f for f in result.findings if f.rule_id == "ITL0003"]
    assert len(itl3) == 1
    assert itl3[0].severity == Severity.MEDIUM


def test_itl0003_negative_scoped_oidc_and_saml(tmp_path: Path) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "ScopedGitHubOIDC",
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "Federated": (
                                "arn:aws:iam::111122223333:oidc-provider/"
                                "token.actions.githubusercontent.com"
                            )
                        },
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {
                            "StringEquals": {
                                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                                "token.actions.githubusercontent.com:sub": (
                                    "repo:acme/payments:ref:refs/heads/main"
                                ),
                            }
                        },
                    },
                ),
                _role_doc(
                    "ScopedOktaSAML",
                    {
                        "Effect": "Allow",
                        "Principal": {"Federated": "arn:aws:iam::111122223333:saml-provider/Okta"},
                        "Action": "sts:AssumeRoleWithSAML",
                        "Condition": {
                            "StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}
                        },
                    },
                ),
            ]
        },
    )
    assert result.findings == []


# --- ITL0004: Service principal domain ---


@pytest.mark.parametrize("bad_svc", ["ec2.amazonaws.co", "lambda.evil.example", ".amazonaws.com"])
def test_itl0004_positive_suspicious_service_principal(tmp_path: Path, bad_svc: str) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "BadSvc",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": bad_svc},
                        "Action": "sts:AssumeRole",
                    },
                )
            ]
        },
    )
    itl4 = [f for f in result.findings if f.rule_id == "ITL0004"]
    assert len(itl4) == 1
    assert itl4[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "good_svc", ["ec2.amazonaws.com", "delivery.logs.amazonaws.com", "cloudtrail.amazon.com"]
)
def test_itl0004_negative_valid_aws_service_principal(tmp_path: Path, good_svc: str) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "GoodSvc",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": good_svc},
                        "Action": "sts:AssumeRole",
                    },
                )
            ]
        },
    )
    assert [f for f in result.findings if f.rule_id == "ITL0004"] == []


# --- ITL0005: Escalation verbs ---


@pytest.mark.parametrize("verb", SINGLE_ACTION_ESCALATION_VERBS)
def test_itl0005_positive_every_single_action_verb(tmp_path: Path, verb: str) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "EscRole",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "EscInline",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [{"Effect": "Allow", "Action": verb, "Resource": "*"}],
                            },
                        }
                    ],
                )
            ]
        },
    )
    itl5 = [f for f in result.findings if f.rule_id == "ITL0005"]
    assert len(itl5) == 1
    assert verb in itl5[0].evidence["single_verbs"]


@pytest.mark.parametrize("partner", ["lambda:CreateFunction", "ec2:RunInstances", "ecs:RunTask"])
def test_itl0005_positive_passrole_compound_across_separate_policies(
    tmp_path: Path, partner: str
) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "CompoundRole",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "PolA",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
                                ],
                            },
                        },
                        {
                            "PolicyName": "PolB",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": partner, "Resource": "*"}
                                ],
                            },
                        },
                    ],
                )
            ]
        },
    )
    itl5 = [f for f in result.findings if f.rule_id == "ITL0005"]
    assert len(itl5) == 1
    assert ["iam:PassRole", partner] in itl5[0].evidence["compound_pairs"]


def test_itl0005_negative_scoped_resource_passrole_alone_and_conditional_skip(
    tmp_path: Path,
) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "ScopedResourceRole",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "Scoped",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "iam:AttachRolePolicy",
                                        "Resource": "arn:aws:iam::111122223333:role/AppOnly",
                                    }
                                ],
                            },
                        }
                    ],
                ),
                _role_doc(
                    "PassRoleOnly",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "PassOnly",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
                                ],
                            },
                        }
                    ],
                ),
                _role_doc(
                    "ConditionalEsc",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "CondPol",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Sid": "CondCreateKey",
                                        "Effect": "Allow",
                                        "Action": "iam:CreateAccessKey",
                                        "Resource": "*",
                                        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": True}},
                                    }
                                ],
                            },
                        }
                    ],
                ),
            ]
        },
    )
    assert [f for f in result.findings if f.rule_id == "ITL0005"] == []
    assert len(result.conditional_skips) == 1
    assert result.conditional_skips[0].verbs == ("iam:CreateAccessKey",)
    assert result.conditional_skips[0].condition_keys == ("aws:MultiFactorAuthPresent",)


# --- ITL0006: Composite external path to escalation ---


def test_itl0006_positive_two_account_group_path_and_role_chaining(tmp_path: Path) -> None:
    # Two-account fixture with user -> group -> cross-account role -> escalation.
    ds = load_paths([FIXTURES / "account_a.json", FIXTURES / "account_b.json"])
    result = analyze(ds, now=FIXED_NOW)
    itl6 = [f for f in result.findings if f.rule_id == "ITL0006"]
    assert len(itl6) == 1
    assert itl6[0].severity == Severity.CRITICAL
    assert itl6[0].resource_name == "ProdBreakGlass"
    assert any(
        "user/bob -> group/CrossAccountOps -> role/ProdBreakGlass" in p
        for p in itl6[0].evidence["group_paths"]
    )

    # Multi-hop role chaining: external -> EntryRole -> TargetAdminRole [ITL0005].
    chained = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "EntryRole",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:role/ExternalRunner"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "HopToAdmin",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "sts:AssumeRole",
                                        "Resource": (
                                            "arn:aws:iam::111122223333:role/TargetAdminRole"
                                        ),
                                    }
                                ],
                            },
                        }
                    ],
                ),
                _role_doc(
                    "TargetAdminRole",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::111122223333:role/EntryRole"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "FullAdmin",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "iam:PutRolePolicy",
                                        "Resource": "*",
                                    }
                                ],
                            },
                        }
                    ],
                ),
            ]
        },
    )
    chained_itl6 = [f for f in chained.findings if f.rule_id == "ITL0006"]
    assert len(chained_itl6) == 1
    assert chained_itl6[0].resource_name == "EntryRole"
    assert chained_itl6[0].evidence["direct_escalation"] is False
    assert chained_itl6[0].evidence["chained_escalation_paths"]


def test_itl0006_negative_internal_admin_or_conditional_external_role(tmp_path: Path) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "InternalAdmin",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "AdminPol",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "iam:AttachRolePolicy",
                                        "Resource": "*",
                                    }
                                ],
                            },
                        }
                    ],
                ),
                _role_doc(
                    "ExternalConditionalOnly",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:role/External"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "CondPol",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "iam:AttachRolePolicy",
                                        "Resource": "*",
                                        "Condition": {"StringEquals": {"aws:ResourceTag/x": "y"}},
                                    }
                                ],
                            },
                        }
                    ],
                ),
            ]
        },
    )
    assert [f for f in result.findings if f.rule_id == "ITL0006"] == []


# --- ITL0007: Stale or never-used role with external trust ---


def test_itl0007_positive_stale_and_never_used_external_roles(tmp_path: Path) -> None:
    stale_date = (FIXED_NOW - timedelta(days=120)).isoformat()
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "NeverUsedExternal",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:role/Partner"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "abc"}},
                    },
                    last_used={},
                ),
                _role_doc(
                    "StaleExternal",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:role/Partner"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "abc"}},
                    },
                    last_used={"LastUsedDate": stale_date, "Region": "us-east-1"},
                ),
            ]
        },
        unused_days=90,
    )
    itl7 = [f for f in result.findings if f.rule_id == "ITL0007"]
    assert len(itl7) == 2
    assert {f.resource_name for f in itl7} == {"NeverUsedExternal", "StaleExternal"}
    assert all(f.severity == Severity.LOW for f in itl7)


def test_itl0007_negative_recent_external_and_never_used_internal_roles(tmp_path: Path) -> None:
    recent_date = (FIXED_NOW - timedelta(days=10)).isoformat()
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "ActiveExternal",
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:role/Partner"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "abc"}},
                    },
                    last_used={"LastUsedDate": recent_date, "Region": "us-east-1"},
                ),
                _role_doc(
                    "UnusedInternalService",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    last_used={},
                ),
            ]
        },
        unused_days=90,
    )
    assert [f for f in result.findings if f.rule_id == "ITL0007"] == []


def test_itl0005_wildcard_actions_and_explicit_deny_override(tmp_path: Path) -> None:
    result = _scan_dict(
        tmp_path,
        {
            "RoleDetailList": [
                _role_doc(
                    "StarAdmin",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "AllWildcard",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                            },
                        }
                    ],
                ),
                _role_doc(
                    "DeniedEscalation",
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                    inline_policies=[
                        {
                            "PolicyName": "AllowThenDeny",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "iam:AttachRolePolicy",
                                        "Resource": "*",
                                    },
                                    {
                                        "Effect": "Deny",
                                        "Action": "iam:*",
                                        "Resource": "*",
                                    },
                                ],
                            },
                        }
                    ],
                ),
            ]
        },
    )
    itl5 = [f for f in result.findings if f.rule_id == "ITL0005"]
    assert len(itl5) == 1
    assert itl5[0].resource_name == "StarAdmin"
    assert len(itl5[0].evidence["single_verbs"]) == len(SINGLE_ACTION_ESCALATION_VERBS)
    assert len(itl5[0].evidence["compound_pairs"]) == 3


def test_static_trust_policy_triggers_trust_rules_without_false_itl0007() -> None:
    ds = load_paths([FIXTURES / "static_trust_policy.json"])
    result = analyze(ds, now=FIXED_NOW)
    rule_ids = {f.rule_id for f in result.findings}
    assert rule_ids == {"ITL0001", "ITL0002"}


def test_itl0007_respects_custom_unused_days_threshold(tmp_path: Path) -> None:
    used_45d = (FIXED_NOW - timedelta(days=45)).isoformat()
    payload = {
        "RoleDetailList": [
            _role_doc(
                "SemiStaleExternal",
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999988887777:role/Partner"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "abc"}},
                },
                last_used={"LastUsedDate": used_45d, "Region": "us-east-1"},
            )
        ]
    }
    res_90 = _scan_dict(tmp_path, payload, unused_days=90)
    assert [f for f in res_90.findings if f.rule_id == "ITL0007"] == []

    res_30 = _scan_dict(tmp_path, payload, unused_days=30)
    itl7 = [f for f in res_30.findings if f.rule_id == "ITL0007"]
    assert len(itl7) == 1
    assert itl7[0].evidence["days_unused"] == 45
