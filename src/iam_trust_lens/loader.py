"""Offline loader for AWS IAM authorization-details dumps and static trust policies."""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from iam_trust_lens.model import (
    AuthzDataset,
    PolicyDocument,
    Principal,
    Role,
    Statement,
    extract_account_id,
    is_valid_account_id,
)

AUTHZ_TOP_LEVEL_KEYS = frozenset(
    {"UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"}
)


class LoadError(Exception):
    """Raised when an input file cannot be read or parsed as IAM data."""


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, bool):
        return (str(value).lower(),)
    if isinstance(value, (int, float)):
        return (str(value),)
    if isinstance(value, list):
        items: list[str] = []
        for item in value:
            if isinstance(item, bool):
                items.append(str(item).lower())
            elif item is not None:
                items.append(str(item))
        return tuple(items)
    return (str(value),)


def decode_policy_document(raw: Any, *, context: str = "policy") -> dict[str, Any]:
    """Decode an IAM policy document from a dict, raw JSON string, or URL-encoded JSON string."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            raise LoadError(f"{context}: empty policy document string")
        candidates: list[str] = []
        if stripped.startswith("{"):
            candidates.append(stripped)
        unquoted = urllib.parse.unquote(stripped)
        if unquoted != stripped:
            candidates.append(unquoted)
        elif not candidates:
            candidates.append(stripped)

        last_err: Exception | None = None
        for candidate in candidates:
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError as exc:
                last_err = exc
                continue
            if not isinstance(parsed, dict):
                raise LoadError(f"{context}: decoded policy document is not a JSON object")
            return parsed
        raise LoadError(f"{context}: invalid policy JSON ({last_err})")
    raise LoadError(f"{context}: expected dict or string policy document, got {type(raw).__name__}")


def _normalize_principals(raw: Any) -> dict[str, tuple[str, ...]]:
    if raw is None:
        return {}
    if isinstance(raw, str):
        if raw.strip() == "*":
            return {"*": ("*",)}
        return {"AWS": (raw.strip(),)}
    if isinstance(raw, dict):
        result: dict[str, tuple[str, ...]] = {}
        for key, value in raw.items():
            vals = tuple(v.strip() for v in _as_str_tuple(value) if v.strip())
            if vals:
                result[str(key)] = vals
        return result
    return {}


def _normalize_conditions(raw: Any) -> dict[str, dict[str, tuple[str, ...]]]:
    if not isinstance(raw, dict):
        return {}
    normalized: dict[str, dict[str, tuple[str, ...]]] = {}
    for operator, key_map in raw.items():
        if not isinstance(key_map, dict):
            continue
        inner: dict[str, tuple[str, ...]] = {}
        for cond_key, cond_val in key_map.items():
            vals = _as_str_tuple(cond_val)
            if vals:
                inner[str(cond_key)] = vals
        if inner:
            normalized[str(operator)] = inner
    return normalized


def parse_policy_statements(
    raw_doc: Any,
    *,
    policy_name: str = "",
    policy_arn: str | None = None,
    source_file: str = "",
) -> tuple[Statement, ...]:
    """Decode and normalize all statements in an IAM policy document."""
    doc = decode_policy_document(raw_doc, context=f"{source_file}:{policy_name or 'policy'}")
    raw_stmts = doc.get("Statement", [])
    if isinstance(raw_stmts, dict):
        raw_stmts = [raw_stmts]
    elif raw_stmts is None:
        raw_stmts = []
    elif not isinstance(raw_stmts, list):
        raise LoadError(
            f"{source_file}:{policy_name or 'policy'}: Statement must be an object or list"
        )

    statements: list[Statement] = []
    for item in raw_stmts:
        if not isinstance(item, dict):
            continue
        effect = str(item.get("Effect", "")).strip()
        if not effect:
            continue
        statements.append(
            Statement(
                effect=effect,
                actions=_as_str_tuple(item.get("Action")),
                not_actions=_as_str_tuple(item.get("NotAction")),
                resources=_as_str_tuple(item.get("Resource")),
                not_resources=_as_str_tuple(item.get("NotResource")),
                principals=_normalize_principals(item.get("Principal")),
                conditions=_normalize_conditions(item.get("Condition")),
                sid=str(item["Sid"]) if item.get("Sid") is not None else None,
                policy_name=policy_name,
                policy_arn=policy_arn,
                source_file=source_file,
            )
        )
    return tuple(statements)


def _parse_inline_policies(
    raw_list: Any,
    *,
    source_file: str,
) -> tuple[PolicyDocument, ...]:
    if not isinstance(raw_list, list):
        return ()
    docs: list[PolicyDocument] = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("PolicyName") or "inline-policy")
        raw_doc = entry.get("PolicyDocument")
        if raw_doc is None:
            continue
        stmts = parse_policy_statements(raw_doc, policy_name=name, source_file=source_file)
        docs.append(
            PolicyDocument(
                name=name,
                statements=stmts,
                arn=None,
                is_managed=False,
                source_file=source_file,
            )
        )
    return tuple(docs)


def _parse_managed_policies(
    raw_policies: Any,
    *,
    source_file: str,
    warnings: list[str],
) -> dict[str, PolicyDocument]:
    if not isinstance(raw_policies, list):
        return {}
    resolved: dict[str, PolicyDocument] = {}
    for entry in raw_policies:
        if not isinstance(entry, dict):
            continue
        arn = str(entry.get("Arn") or "").strip()
        name = str(entry.get("PolicyName") or arn or "managed-policy")
        if not arn:
            warnings.append(f"{source_file}: skipped managed policy '{name}' missing Arn")
            continue

        versions = entry.get("PolicyVersionList")
        if not isinstance(versions, list) or not versions:
            warnings.append(f"{source_file}: managed policy '{arn}' has no PolicyVersionList")
            continue

        default_version_id = entry.get("DefaultVersionId")
        chosen: dict[str, Any] | None = None
        for ver in versions:
            if isinstance(ver, dict) and ver.get("IsDefaultVersion") is True:
                chosen = ver
                break
        if chosen is None and default_version_id is not None:
            for ver in versions:
                if isinstance(ver, dict) and ver.get("VersionId") == default_version_id:
                    chosen = ver
                    break
        if chosen is None:
            for ver in versions:
                if isinstance(ver, dict) and ver.get("Document") is not None:
                    chosen = ver
                    break

        if chosen is None or chosen.get("Document") is None:
            warnings.append(f"{source_file}: managed policy '{arn}' has no readable Document")
            continue

        version_id = str(chosen.get("VersionId")) if chosen.get("VersionId") is not None else None
        stmts = parse_policy_statements(
            chosen["Document"],
            policy_name=name,
            policy_arn=arn,
            source_file=source_file,
        )
        resolved[arn] = PolicyDocument(
            name=name,
            statements=stmts,
            arn=arn,
            is_managed=True,
            version_id=version_id,
            source_file=source_file,
        )
    return resolved


def _extract_attached_arns(raw_attached: Any) -> tuple[str, ...]:
    if not isinstance(raw_attached, list):
        return ()
    arns: list[str] = []
    for item in raw_attached:
        if isinstance(item, dict) and item.get("PolicyArn"):
            arns.append(str(item["PolicyArn"]).strip())
        elif isinstance(item, str) and item.strip():
            arns.append(item.strip())
    return tuple(arns)


def _parse_iso_datetime(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_role_entry(
    entry: dict[str, Any],
    *,
    source_file: str,
    account_hint: str | None = None,
    has_last_used_metadata: bool = True,
) -> tuple[Role, tuple[str, ...]]:
    role_name = str(entry.get("RoleName") or Path(source_file).stem)
    role_arn = str(entry.get("Arn") or "").strip()
    account_id = extract_account_id(role_arn) if role_arn else account_hint
    if not role_arn:
        if account_id:
            role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
        else:
            role_arn = f"role:{role_name}"

    trust_raw = entry.get("AssumeRolePolicyDocument")
    trust_statements: tuple[Statement, ...] = ()
    if trust_raw is not None:
        trust_statements = parse_policy_statements(
            trust_raw,
            policy_name="AssumeRolePolicyDocument",
            source_file=source_file,
        )

    inline_policies = _parse_inline_policies(entry.get("RolePolicyList"), source_file=source_file)
    attached_arns = _extract_attached_arns(entry.get("AttachedManagedPolicies"))

    raw_last_used = entry.get("RoleLastUsed")
    last_used_date: datetime | None = None
    last_used_region: str | None = None
    if isinstance(raw_last_used, dict):
        last_used_date = _parse_iso_datetime(raw_last_used.get("LastUsedDate"))
        region = raw_last_used.get("Region")
        if region is not None:
            last_used_region = str(region)

    role = Role(
        name=role_name,
        arn=role_arn,
        account_id=account_id,
        path=str(entry.get("Path") or "/"),
        trust_statements=trust_statements,
        inline_policies=inline_policies,
        attached_policies=(),
        unresolved_policy_arns=attached_arns,
        last_used_date=last_used_date,
        last_used_region=last_used_region,
        has_last_used_metadata=has_last_used_metadata,
        is_static_trust_policy=False,
        source_file=source_file,
    )
    return role, attached_arns


def _resolve_attached_for_entity(
    attached_arns: tuple[str, ...],
    local_policies: dict[str, PolicyDocument],
    global_policies: dict[str, PolicyDocument],
) -> tuple[tuple[PolicyDocument, ...], tuple[str, ...]]:
    resolved: list[PolicyDocument] = []
    unresolved: list[str] = []
    for arn in attached_arns:
        doc = local_policies.get(arn) or global_policies.get(arn)
        if doc is not None:
            resolved.append(doc)
        else:
            unresolved.append(arn)
    return tuple(resolved), tuple(unresolved)


def _expand_input_paths(paths: Sequence[Path]) -> list[Path]:
    expanded: list[Path] = []
    for path in paths:
        if not path.exists():
            raise LoadError(f"Path does not exist: {path}")
        if path.is_dir():
            json_files = sorted(p for p in path.rglob("*.json") if p.is_file())
            if not json_files:
                raise LoadError(f"Directory contains no .json files: {path}")
            expanded.extend(json_files)
        elif path.is_file():
            expanded.append(path)
        else:
            raise LoadError(f"Unsupported path type: {path}")
    return expanded


def load_paths(paths: Sequence[Path | str]) -> AuthzDataset:
    """Load one or more IAM authorization-details dumps or static trust-policy JSON files."""
    if not paths:
        raise LoadError("At least one input path is required")

    resolved_paths = _expand_input_paths([Path(p) for p in paths])
    dataset = AuthzDataset()

    # Keep per-file managed policy maps plus pending attached ARNs so cross-file
    # managed policies (e.g., AWS-managed policies present in one file) resolve cleanly.
    pending_users: list[tuple[Principal, tuple[str, ...], dict[str, PolicyDocument]]] = []
    pending_groups: list[tuple[Principal, tuple[str, ...], dict[str, PolicyDocument]]] = []
    pending_roles: list[tuple[Role, tuple[str, ...], dict[str, PolicyDocument]]] = []

    for file_path in resolved_paths:
        source_label = str(file_path)
        dataset.source_files.append(source_label)
        try:
            raw_text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise LoadError(f"Unable to read '{source_label}': {exc}") from exc

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise LoadError(f"Invalid JSON in '{source_label}': {exc}") from exc

        if not isinstance(data, dict):
            raise LoadError(
                f"Expected a JSON object in '{source_label}', got {type(data).__name__}"
            )

        if AUTHZ_TOP_LEVEL_KEYS.intersection(data.keys()):
            _load_authz_details(
                data,
                source_label=source_label,
                dataset=dataset,
                pending_users=pending_users,
                pending_groups=pending_groups,
                pending_roles=pending_roles,
            )
        elif "Role" in data and isinstance(data["Role"], dict):
            role, attached_arns = _parse_role_entry(
                data["Role"],
                source_file=source_label,
                has_last_used_metadata="RoleLastUsed" in data["Role"],
            )
            if role.account_id:
                dataset.account_ids.add(role.account_id)
            pending_roles.append((role, attached_arns, {}))
        elif "AssumeRolePolicyDocument" in data:
            role, attached_arns = _parse_role_entry(
                data,
                source_file=source_label,
                has_last_used_metadata="RoleLastUsed" in data,
            )
            if role.account_id:
                dataset.account_ids.add(role.account_id)
            pending_roles.append((role, attached_arns, {}))
        elif "Statement" in data:
            trust_statements = parse_policy_statements(
                data,
                policy_name=file_path.name,
                source_file=source_label,
            )
            role_name = file_path.stem
            role = Role(
                name=role_name,
                arn=f"trust-policy:{file_path.name}",
                account_id=None,
                path="/",
                trust_statements=trust_statements,
                has_last_used_metadata=False,
                is_static_trust_policy=True,
                source_file=source_label,
            )
            pending_roles.append((role, (), {}))
        elif not data:
            # Empty JSON object yields zero entities (handled or caught by --fail-on-empty).
            dataset.parse_warnings.append(f"{source_label}: empty JSON object")
        else:
            raise LoadError(
                f"Unrecognized IAM JSON schema in '{source_label}'. Expected "
                "get-account-authorization-details output, get-role output, or a policy document "
                "with 'Statement'."
            )

    # Second pass: resolve attached managed policies against local then global policy maps.
    for user, attached_arns, local_policies in pending_users:
        resolved_docs, unresolved = _resolve_attached_for_entity(
            attached_arns, local_policies, dataset.managed_policies
        )
        dataset.users.append(
            Principal(
                id=user.id,
                kind=user.kind,
                name=user.name,
                account_id=user.account_id,
                arn=user.arn,
                path=user.path,
                groups=user.groups,
                inline_policies=user.inline_policies,
                attached_policies=resolved_docs,
                unresolved_policy_arns=unresolved,
                source_file=user.source_file,
            )
        )

    for group, attached_arns, local_policies in pending_groups:
        resolved_docs, unresolved = _resolve_attached_for_entity(
            attached_arns, local_policies, dataset.managed_policies
        )
        dataset.groups.append(
            Principal(
                id=group.id,
                kind=group.kind,
                name=group.name,
                account_id=group.account_id,
                arn=group.arn,
                path=group.path,
                groups=(),
                inline_policies=group.inline_policies,
                attached_policies=resolved_docs,
                unresolved_policy_arns=unresolved,
                source_file=group.source_file,
            )
        )

    for role, attached_arns, local_policies in pending_roles:
        resolved_docs, unresolved = _resolve_attached_for_entity(
            attached_arns, local_policies, dataset.managed_policies
        )
        dataset.roles.append(
            Role(
                name=role.name,
                arn=role.arn,
                account_id=role.account_id,
                path=role.path,
                trust_statements=role.trust_statements,
                inline_policies=role.inline_policies,
                attached_policies=resolved_docs,
                unresolved_policy_arns=unresolved,
                last_used_date=role.last_used_date,
                last_used_region=role.last_used_region,
                has_last_used_metadata=role.has_last_used_metadata,
                is_static_trust_policy=role.is_static_trust_policy,
                source_file=role.source_file,
            )
        )

    return dataset


def _load_authz_details(
    data: dict[str, Any],
    *,
    source_label: str,
    dataset: AuthzDataset,
    pending_users: list[tuple[Principal, tuple[str, ...], dict[str, PolicyDocument]]],
    pending_groups: list[tuple[Principal, tuple[str, ...], dict[str, PolicyDocument]]],
    pending_roles: list[tuple[Role, tuple[str, ...], dict[str, PolicyDocument]]],
) -> None:
    local_policies = _parse_managed_policies(
        data.get("Policies"), source_file=source_label, warnings=dataset.parse_warnings
    )
    dataset.managed_policies.update(local_policies)

    # Infer account ID from any entity ARN in this file for entries missing Arn.
    file_account_id: str | None = None
    for key in ("RoleDetailList", "UserDetailList", "GroupDetailList", "Policies"):
        entries = data.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict) and entry.get("Arn"):
                acct = extract_account_id(str(entry["Arn"]))
                if acct:
                    file_account_id = acct
                    dataset.account_ids.add(acct)
                    break
        if file_account_id:
            break

    # Users
    raw_users = data.get("UserDetailList")
    if isinstance(raw_users, list):
        for entry in raw_users:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("UserName") or "unknown-user")
            arn = str(entry.get("Arn") or "").strip()
            acct = extract_account_id(arn) if arn else file_account_id
            if acct:
                dataset.account_ids.add(acct)
            if not arn:
                arn = f"arn:aws:iam::{acct}:user/{name}" if acct else f"user:{name}"
            raw_groups = entry.get("GroupList")
            groups = tuple(str(g) for g in raw_groups if g) if isinstance(raw_groups, list) else ()
            inline = _parse_inline_policies(entry.get("UserPolicyList"), source_file=source_label)
            attached_arns = _extract_attached_arns(entry.get("AttachedManagedPolicies"))
            principal = Principal(
                id=arn,
                kind="user",
                name=name,
                account_id=acct,
                arn=arn,
                path=str(entry.get("Path") or "/"),
                groups=groups,
                inline_policies=inline,
                source_file=source_label,
            )
            pending_users.append((principal, attached_arns, local_policies))

    # Groups
    raw_groups = data.get("GroupDetailList")
    if isinstance(raw_groups, list):
        for entry in raw_groups:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("GroupName") or "unknown-group")
            arn = str(entry.get("Arn") or "").strip()
            acct = extract_account_id(arn) if arn else file_account_id
            if acct:
                dataset.account_ids.add(acct)
            if not arn:
                arn = f"arn:aws:iam::{acct}:group/{name}" if acct else f"group:{name}"
            inline = _parse_inline_policies(entry.get("GroupPolicyList"), source_file=source_label)
            attached_arns = _extract_attached_arns(entry.get("AttachedManagedPolicies"))
            principal = Principal(
                id=arn,
                kind="group",
                name=name,
                account_id=acct,
                arn=arn,
                path=str(entry.get("Path") or "/"),
                inline_policies=inline,
                source_file=source_label,
            )
            pending_groups.append((principal, attached_arns, local_policies))

    # Roles
    raw_roles = data.get("RoleDetailList")
    if isinstance(raw_roles, list):
        for entry in raw_roles:
            if not isinstance(entry, dict):
                continue
            role, attached_arns = _parse_role_entry(
                entry,
                source_file=source_label,
                account_hint=file_account_id,
                has_last_used_metadata=True,
            )
            if role.account_id:
                dataset.account_ids.add(role.account_id)
            pending_roles.append((role, attached_arns, local_policies))


def load_org_accounts_file(path: Path | str) -> set[str]:
    """Load trusted AWS account IDs from a text file (one per line) or JSON file.

    Supported formats:
    - Plain text: one 12-digit account ID per line (blank lines and `#` comments ignored)
    - JSON array of 12-digit account ID strings
    - JSON object matching `aws organizations list-accounts` (`{"Accounts": [{"Id": "..."}]}`)
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise LoadError(f"Org accounts file not found: {file_path}")
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LoadError(f"Unable to read org accounts file '{file_path}': {exc}") from exc

    stripped = raw_text.strip()
    if not stripped:
        return set()

    accounts: set[str] = set()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise LoadError(f"Invalid JSON in org accounts file '{file_path}': {exc}") from exc
        if isinstance(parsed, list):
            for idx, item in enumerate(parsed):
                acct = str(item).strip()
                if not is_valid_account_id(acct):
                    raise LoadError(
                        f"Invalid AWS account ID '{acct}' at index {idx} in '{file_path}'"
                    )
                accounts.add(acct)
            return accounts
        if isinstance(parsed, dict) and isinstance(parsed.get("Accounts"), list):
            for idx, entry in enumerate(parsed["Accounts"]):
                if not isinstance(entry, dict) or "Id" not in entry:
                    raise LoadError(f"Missing 'Id' in Accounts[{idx}] in '{file_path}'")
                acct = str(entry["Id"]).strip()
                if not is_valid_account_id(acct):
                    raise LoadError(
                        f"Invalid AWS account ID '{acct}' in Accounts[{idx}] in '{file_path}'"
                    )
                accounts.add(acct)
            return accounts
        raise LoadError(
            f"Unsupported JSON structure in org accounts file '{file_path}'. "
            "Expected a list of 12-digit account IDs or an object with 'Accounts'."
        )

    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        if not is_valid_account_id(cleaned):
            raise LoadError(
                f"Invalid AWS account ID '{cleaned}' at line {line_no} of '{file_path}'"
            )
        accounts.add(cleaned)
    return accounts
