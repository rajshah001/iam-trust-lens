"""Offline tests for IAM authorization-details and static trust-policy loader."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path

import pytest

from iam_trust_lens.loader import (
    LoadError,
    decode_policy_document,
    load_org_accounts_file,
    load_paths,
)

FIXTURES = Path(__file__).parent / "fixtures" / "authz"


def test_decode_policy_document_dict_plain_and_urlencoded() -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
    assert decode_policy_document(doc) == doc
    plain_json = json.dumps(doc)
    assert decode_policy_document(plain_json) == doc
    encoded = urllib.parse.quote(plain_json, safe="")
    assert decode_policy_document(encoded) == doc


def test_decode_policy_document_preserves_plus_in_values() -> None:
    raw = urllib.parse.quote(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "abc+123"}},
                    }
                ],
            }
        ),
        safe="",
    )
    decoded = decode_policy_document(raw)
    assert decoded["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"] == "abc+123"


def test_loader_resolves_managed_policy_default_version() -> None:
    dataset = load_paths([FIXTURES / "clean.json"])
    assert len(dataset.users) == 1
    assert len(dataset.groups) == 1
    assert len(dataset.roles) == 2

    devs = dataset.groups[0]
    assert devs.name == "Developers"
    assert len(devs.attached_policies) == 1
    pol = devs.attached_policies[0]
    assert pol.version_id == "v2"
    # v1 had iam:AttachRolePolicy, v2 (default, URL-encoded) has s3:GetObject/s3:ListBucket.
    actions = {a for stmt in pol.statements for a in stmt.actions}
    assert actions == {"s3:GetObject", "s3:ListBucket"}


def test_loader_falls_back_to_default_version_id_when_flag_absent(tmp_path: Path) -> None:
    payload = {
        "RoleDetailList": [
            {
                "RoleName": "Worker",
                "Arn": "arn:aws:iam::111122223333:role/Worker",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                },
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "CustomPol",
                        "PolicyArn": "arn:aws:iam::111122223333:policy/CustomPol",
                    }
                ],
            }
        ],
        "Policies": [
            {
                "PolicyName": "CustomPol",
                "Arn": "arn:aws:iam::111122223333:policy/CustomPol",
                "DefaultVersionId": "v3",
                "PolicyVersionList": [
                    {
                        "VersionId": "v1",
                        "Document": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
                        },
                    },
                    {
                        "VersionId": "v3",
                        "Document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:CreateAccessKey",
                                    "Resource": "*",
                                }
                            ],
                        },
                    },
                ],
            }
        ],
    }
    dump = tmp_path / "fallback.json"
    dump.write_text(json.dumps(payload), encoding="utf-8")

    dataset = load_paths([dump])
    role = dataset.roles[0]
    assert len(role.trust_statements) == 1
    assert len(role.attached_policies) == 1
    assert role.attached_policies[0].version_id == "v3"
    assert role.attached_policies[0].statements[0].actions == ("iam:CreateAccessKey",)


def test_loader_handles_missing_optional_fields_gracefully(tmp_path: Path) -> None:
    payload = {
        "UserDetailList": [{"UserName": "minimal-user"}],
        "GroupDetailList": [{"GroupName": "minimal-group"}],
        "RoleDetailList": [
            {
                "RoleName": "minimal-role",
                "AttachedManagedPolicies": [
                    {"PolicyArn": "arn:aws:iam::111122223333:policy/DoesNotExist"}
                ],
            }
        ],
    }
    dump = tmp_path / "minimal.json"
    dump.write_text(json.dumps(payload), encoding="utf-8")

    dataset = load_paths([dump])
    assert dataset.users[0].name == "minimal-user"
    assert dataset.users[0].groups == ()
    assert dataset.groups[0].name == "minimal-group"
    assert dataset.roles[0].name == "minimal-role"
    assert dataset.roles[0].last_used_date is None
    assert dataset.roles[0].unresolved_policy_arns == (
        "arn:aws:iam::111122223333:policy/DoesNotExist",
    )


def test_loader_parses_static_trust_policy_and_get_role_wrapper(tmp_path: Path) -> None:
    static_ds = load_paths([FIXTURES / "static_trust_policy.json"])
    assert len(static_ds.roles) == 1
    role = static_ds.roles[0]
    assert role.is_static_trust_policy is True
    assert role.has_last_used_metadata is False
    assert len(role.trust_statements) == 1

    get_role_file = tmp_path / "get_role.json"
    get_role_file.write_text(
        json.dumps(
            {
                "Role": {
                    "RoleName": "SingleExportRole",
                    "Arn": "arn:aws:iam::111122223333:role/SingleExportRole",
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    },
                    "RoleLastUsed": {"LastUsedDate": "2026-12-01T00:00:00+00:00"},
                }
            }
        ),
        encoding="utf-8",
    )
    single_ds = load_paths([get_role_file])
    assert single_ds.roles[0].name == "SingleExportRole"
    assert single_ds.roles[0].has_last_used_metadata is True
    assert single_ds.roles[0].last_used_date is not None


def test_loader_directory_expansion(tmp_path: Path) -> None:
    sub = tmp_path / "exports"
    sub.mkdir()
    (sub / "a.json").write_text((FIXTURES / "account_a.json").read_text(encoding="utf-8"))
    (sub / "b.json").write_text((FIXTURES / "account_b.json").read_text(encoding="utf-8"))
    dataset = load_paths([sub])
    assert dataset.account_ids == {"222233334444", "333344445555"}
    assert len(dataset.roles) == 3


def test_loader_errors_on_invalid_json_missing_or_unknown_schema(tmp_path: Path) -> None:
    with pytest.raises(LoadError, match="does not exist"):
        load_paths([tmp_path / "nope.json"])

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(LoadError, match="Invalid JSON"):
        load_paths([bad_json])

    unknown = tmp_path / "unknown.json"
    unknown.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    with pytest.raises(LoadError, match="Unrecognized IAM JSON schema"):
        load_paths([unknown])


def test_load_org_accounts_file_text_and_json_formats(tmp_path: Path) -> None:
    txt = tmp_path / "accounts.txt"
    txt.write_text(
        "# Organization accounts\n\n111122223333 # prod\n222233334444\n",
        encoding="utf-8",
    )
    assert load_org_accounts_file(txt) == {"111122223333", "222233334444"}

    json_list = tmp_path / "accounts_list.json"
    json_list.write_text(json.dumps(["333344445555", "444455556666"]), encoding="utf-8")
    assert load_org_accounts_file(json_list) == {"333344445555", "444455556666"}

    aws_org = tmp_path / "org_list.json"
    aws_org.write_text(
        json.dumps(
            {
                "Accounts": [
                    {"Id": "555566667777", "Name": "Security"},
                    {"Id": "666677778888", "Name": "Shared"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert load_org_accounts_file(aws_org) == {"555566667777", "666677778888"}

    bad = tmp_path / "bad_accounts.txt"
    bad.write_text("not-an-account-id\n", encoding="utf-8")
    with pytest.raises(LoadError, match="Invalid AWS account ID"):
        load_org_accounts_file(bad)
