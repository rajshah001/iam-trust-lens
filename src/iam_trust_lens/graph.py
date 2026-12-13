"""Trust and membership graph construction and path analysis for IAM entities."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

from iam_trust_lens.model import (
    AuthzDataset,
    Role,
    Statement,
    extract_account_id,
    is_account_root_principal,
    matches_iam_resource,
    parse_arn,
)


@dataclass
class GraphNode:
    """Node in the IAM trust and membership graph."""

    id: str
    kind: str  # user | group | role | external_account | aws_service | federated
    label: str
    account_id: str | None = None
    arn: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "account_id": self.account_id,
            "arn": self.arn,
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class GraphEdge:
    """Directed edge in the IAM trust and membership graph."""

    source: str
    target: str
    kind: str  # member-of | can-assume
    cross_account: bool = False
    conditions: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        serialized_conditions = {
            op: {k: list(v) for k, v in kmap.items()} for op, kmap in self.conditions.items()
        }
        return {
            "source": self.source,
            "target": self.target,
            "kind": self.kind,
            "cross_account": self.cross_account,
            "conditions": serialized_conditions,
            "metadata": self.metadata,
        }


class TrustGraph:
    """Directed graph of users, groups, roles, external accounts, services, and providers."""

    def __init__(self) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._outgoing: dict[str, list[GraphEdge]] = {}
        self._incoming: dict[str, list[GraphEdge]] = {}

    def add_node(self, node: GraphNode) -> GraphNode:
        existing = self.nodes.get(node.id)
        if existing is not None:
            return existing
        self.nodes[node.id] = node
        self._outgoing.setdefault(node.id, [])
        self._incoming.setdefault(node.id, [])
        return node

    def add_edge(self, edge: GraphEdge) -> None:
        key = (edge.source, edge.target, edge.kind)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(edge)
        self._outgoing.setdefault(edge.source, []).append(edge)
        self._incoming.setdefault(edge.target, []).append(edge)

    def outgoing_edges(self, node_id: str, *, kind: str | None = None) -> list[GraphEdge]:
        edges = self._outgoing.get(node_id, [])
        if kind is None:
            return list(edges)
        return [e for e in edges if e.kind == kind]

    def incoming_edges(self, node_id: str, *, kind: str | None = None) -> list[GraphEdge]:
        edges = self._incoming.get(node_id, [])
        if kind is None:
            return list(edges)
        return [e for e in edges if e.kind == kind]

    def cross_account_edges(self) -> list[GraphEdge]:
        return [e for e in self.edges if e.cross_account]

    def find_reachable_roles(
        self, start_role_id: str, *, max_depth: int = 6
    ) -> dict[str, list[str]]:
        """Find all roles reachable from `start_role_id` via `can-assume` edges (cycle-safe)."""
        reachable: dict[str, list[str]] = {}
        queue: deque[tuple[str, list[str]]] = deque([(start_role_id, [start_role_id])])
        visited: set[str] = {start_role_id}

        while queue:
            current, path = queue.popleft()
            if len(path) - 1 >= max_depth:
                continue
            for edge in self.outgoing_edges(current, kind="can-assume"):
                nxt = edge.target
                if nxt in visited:
                    continue
                nxt_node = self.nodes.get(nxt)
                if nxt_node is None or nxt_node.kind != "role":
                    continue
                visited.add(nxt)
                new_path = [*path, nxt]
                reachable[nxt] = new_path
                queue.append((nxt, new_path))
        return reachable

    def find_inbound_paths(self, target_id: str, *, max_depth: int = 6) -> list[list[str]]:
        """Trace simple inbound paths (via `member-of` and `can-assume`) into `target_id`."""
        paths: list[list[str]] = []
        stack: list[tuple[str, list[str]]] = [(target_id, [target_id])]

        while stack:
            current, rev_path = stack.pop()
            incoming = self.incoming_edges(current)
            if not incoming or len(rev_path) - 1 >= max_depth:
                if len(rev_path) > 1:
                    paths.append(list(reversed(rev_path)))
                continue
            extended = False
            for edge in incoming:
                if edge.source in rev_path:
                    continue
                extended = True
                stack.append((edge.source, [*rev_path, edge.source]))
            if not extended and len(rev_path) > 1:
                paths.append(list(reversed(rev_path)))

        # Sort deterministically for stable reporting.
        paths.sort(key=lambda p: (len(p), p))
        return paths

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [
                n.to_dict() for n in sorted(self.nodes.values(), key=lambda x: (x.kind, x.id))
            ],
            "edges": [
                e.to_dict() for e in sorted(self.edges, key=lambda x: (x.kind, x.source, x.target))
            ],
        }


def _statements_allow_assume_role(statements: list[Statement], role_arn: str) -> bool:
    """Return True if statements allow `sts:AssumeRole` on `role_arn` without unconditional Deny."""
    allowed = False
    for stmt in statements:
        if not stmt.allows_action("sts:AssumeRole"):
            continue
        res_match = False
        if stmt.resources:
            res_match = any(matches_iam_resource(pat, role_arn) for pat in stmt.resources)
        elif stmt.not_resources:
            res_match = not any(matches_iam_resource(pat, role_arn) for pat in stmt.not_resources)
        if not res_match:
            continue
        if stmt.is_deny and not stmt.has_condition:
            return False
        if stmt.is_allow:
            allowed = True
    return allowed


def _short_federated_label(provider: str) -> str:
    parsed = parse_arn(provider)
    if parsed and "/" in parsed["resource"]:
        return parsed["resource"].split("/", 1)[1]
    return provider


def _short_principal_label(principal: str) -> str:
    if principal == "*":
        return "Anyone (*)"
    if is_account_root_principal(principal):
        acct = extract_account_id(principal)
        return f"Account {acct} (root)" if acct else principal
    parsed = parse_arn(principal)
    if parsed:
        acct = parsed["account"]
        res = parsed["resource"]
        return f"{acct}:{res}" if acct else res
    return principal


def build_trust_graph(dataset: AuthzDataset) -> TrustGraph:
    """Build a directed IAM trust and group-membership graph from an AuthzDataset."""
    graph = TrustGraph()

    # Index loaded entities for exact resolution.
    groups_by_acct_name: dict[tuple[str | None, str], str] = {}
    groups_by_name: dict[str, str] = {}
    loaded_principals_by_arn: dict[str, tuple[str, str | None]] = {}

    for group in dataset.groups:
        graph.add_node(
            GraphNode(
                id=group.id,
                kind="group",
                label=group.name,
                account_id=group.account_id,
                arn=group.arn,
                metadata={"source_file": group.source_file},
            )
        )
        groups_by_acct_name[(group.account_id, group.name)] = group.id
        groups_by_name.setdefault(group.name, group.id)

    for user in dataset.users:
        graph.add_node(
            GraphNode(
                id=user.id,
                kind="user",
                label=user.name,
                account_id=user.account_id,
                arn=user.arn,
                metadata={"source_file": user.source_file},
            )
        )
        if user.arn:
            loaded_principals_by_arn[user.arn] = (user.id, user.account_id)

        for group_name in user.groups:
            group_id = groups_by_acct_name.get((user.account_id, group_name)) or groups_by_name.get(
                group_name
            )
            if group_id is None:
                group_id = (
                    f"arn:aws:iam::{user.account_id}:group/{group_name}"
                    if user.account_id
                    else f"group:{group_name}"
                )
                graph.add_node(
                    GraphNode(
                        id=group_id,
                        kind="group",
                        label=group_name,
                        account_id=user.account_id,
                        arn=group_id if group_id.startswith("arn:") else None,
                        metadata={"placeholder": True},
                    )
                )
                groups_by_acct_name[(user.account_id, group_name)] = group_id
            graph.add_edge(
                GraphEdge(
                    source=user.id,
                    target=group_id,
                    kind="member-of",
                    cross_account=False,
                )
            )

    for role in dataset.roles:
        graph.add_node(
            GraphNode(
                id=role.arn,
                kind="role",
                label=role.name,
                account_id=role.account_id,
                arn=role.arn,
                metadata={
                    "source_file": role.source_file,
                    "is_static_trust_policy": role.is_static_trust_policy,
                },
            )
        )
        loaded_principals_by_arn[role.arn] = (role.arn, role.account_id)

    # Precompute entities by account for expanding account-root / wildcard trust edges.
    users_by_acct: dict[str | None, list[Any]] = {}
    groups_by_acct: dict[str | None, list[Any]] = {}
    roles_by_acct: dict[str | None, list[Role]] = {}
    for user in dataset.users:
        users_by_acct.setdefault(user.account_id, []).append(user)
    for group in dataset.groups:
        groups_by_acct.setdefault(group.account_id, []).append(group)
    for role in dataset.roles:
        roles_by_acct.setdefault(role.account_id, []).append(role)

    # Add trust-policy `can-assume` edges.
    for role in dataset.roles:
        for stmt in role.trust_statements:
            if not stmt.grants_assume_role():
                continue

            for ptype, principals in stmt.principals.items():
                ptype_lower = ptype.lower()
                for principal in principals:
                    if ptype == "*" or principal == "*":
                        node_id = "wildcard:*"
                        graph.add_node(
                            GraphNode(
                                id=node_id,
                                kind="external_account",
                                label="Anyone (*)",
                                metadata={"wildcard": True},
                            )
                        )
                        graph.add_edge(
                            GraphEdge(
                                source=node_id,
                                target=role.arn,
                                kind="can-assume",
                                cross_account=True,
                                conditions=stmt.conditions,
                                metadata={"principal_type": ptype, "raw_principal": principal},
                            )
                        )
                        _expand_loaded_callers(
                            graph=graph,
                            target_role=role,
                            caller_account=None,
                            all_accounts=True,
                            users_by_acct=users_by_acct,
                            groups_by_acct=groups_by_acct,
                            roles_by_acct=roles_by_acct,
                            conditions=stmt.conditions,
                        )
                    elif ptype_lower == "service":
                        svc_id = f"service:{principal}"
                        graph.add_node(
                            GraphNode(
                                id=svc_id,
                                kind="aws_service",
                                label=principal,
                                metadata={"service": principal},
                            )
                        )
                        graph.add_edge(
                            GraphEdge(
                                source=svc_id,
                                target=role.arn,
                                kind="can-assume",
                                cross_account=False,
                                conditions=stmt.conditions,
                                metadata={"principal_type": "Service", "raw_principal": principal},
                            )
                        )
                    elif ptype_lower == "federated":
                        fed_id = f"federated:{principal}"
                        graph.add_node(
                            GraphNode(
                                id=fed_id,
                                kind="federated",
                                label=_short_federated_label(principal),
                                arn=principal if principal.startswith("arn:") else None,
                                account_id=extract_account_id(principal),
                                metadata={"provider": principal},
                            )
                        )
                        graph.add_edge(
                            GraphEdge(
                                source=fed_id,
                                target=role.arn,
                                kind="can-assume",
                                cross_account=True,
                                conditions=stmt.conditions,
                                metadata={
                                    "principal_type": "Federated",
                                    "raw_principal": principal,
                                },
                            )
                        )
                    else:
                        # AWS principal (specific loaded entity, account root, or external ARN)
                        if principal in loaded_principals_by_arn:
                            src_id, src_acct = loaded_principals_by_arn[principal]
                            cross = bool(
                                src_acct and role.account_id and src_acct != role.account_id
                            ) or (role.account_id is None)
                            graph.add_edge(
                                GraphEdge(
                                    source=src_id,
                                    target=role.arn,
                                    kind="can-assume",
                                    cross_account=cross,
                                    conditions=stmt.conditions,
                                    metadata={"principal_type": ptype, "raw_principal": principal},
                                )
                            )
                        elif is_account_root_principal(principal):
                            acct = extract_account_id(principal)
                            node_id = f"account:{acct}" if acct else f"principal:{principal}"
                            cross = (role.account_id is None) or (acct != role.account_id)
                            graph.add_node(
                                GraphNode(
                                    id=node_id,
                                    kind="external_account",
                                    label=_short_principal_label(principal),
                                    account_id=acct,
                                    arn=principal if principal.startswith("arn:") else None,
                                    metadata={"account_root": True, "same_account": not cross},
                                )
                            )
                            graph.add_edge(
                                GraphEdge(
                                    source=node_id,
                                    target=role.arn,
                                    kind="can-assume",
                                    cross_account=cross,
                                    conditions=stmt.conditions,
                                    metadata={"principal_type": ptype, "raw_principal": principal},
                                )
                            )
                            if acct is not None:
                                _expand_loaded_callers(
                                    graph=graph,
                                    target_role=role,
                                    caller_account=acct,
                                    all_accounts=False,
                                    users_by_acct=users_by_acct,
                                    groups_by_acct=groups_by_acct,
                                    roles_by_acct=roles_by_acct,
                                    conditions=stmt.conditions,
                                )
                        else:
                            acct = extract_account_id(principal)
                            cross = (role.account_id is None) or (acct != role.account_id)
                            graph.add_node(
                                GraphNode(
                                    id=principal,
                                    kind="external_account",
                                    label=_short_principal_label(principal),
                                    account_id=acct,
                                    arn=principal if principal.startswith("arn:") else None,
                                    metadata={"raw_principal": principal},
                                )
                            )
                            graph.add_edge(
                                GraphEdge(
                                    source=principal,
                                    target=role.arn,
                                    kind="can-assume",
                                    cross_account=cross,
                                    conditions=stmt.conditions,
                                    metadata={"principal_type": ptype, "raw_principal": principal},
                                )
                            )

    return graph


def _expand_loaded_callers(
    *,
    graph: TrustGraph,
    target_role: Role,
    caller_account: str | None,
    all_accounts: bool,
    users_by_acct: dict[str | None, list[Any]],
    groups_by_acct: dict[str | None, list[Any]],
    roles_by_acct: dict[str | None, list[Role]],
    conditions: dict[str, dict[str, tuple[str, ...]]],
) -> None:
    """Link loaded users, groups, and roles that hold `sts:AssumeRole` on `target_role`."""
    if all_accounts:
        candidate_users = [u for group_list in users_by_acct.values() for u in group_list]
        candidate_groups = [g for group_list in groups_by_acct.values() for g in group_list]
        candidate_roles = [r for role_list in roles_by_acct.values() for r in role_list]
    else:
        candidate_users = users_by_acct.get(caller_account, [])
        candidate_groups = groups_by_acct.get(caller_account, [])
        candidate_roles = roles_by_acct.get(caller_account, [])

    for group in candidate_groups:
        if _statements_allow_assume_role(group.all_statements(), target_role.arn):
            cross = (target_role.account_id is None) or (group.account_id != target_role.account_id)
            graph.add_edge(
                GraphEdge(
                    source=group.id,
                    target=target_role.arn,
                    kind="can-assume",
                    cross_account=cross,
                    conditions=conditions,
                    metadata={"inferred_from_identity_policy": True},
                )
            )

    for user in candidate_users:
        if _statements_allow_assume_role(user.all_statements(), target_role.arn):
            cross = (target_role.account_id is None) or (user.account_id != target_role.account_id)
            graph.add_edge(
                GraphEdge(
                    source=user.id,
                    target=target_role.arn,
                    kind="can-assume",
                    cross_account=cross,
                    conditions=conditions,
                    metadata={"inferred_from_identity_policy": True},
                )
            )

    for src_role in candidate_roles:
        if src_role.arn == target_role.arn:
            continue
        if _statements_allow_assume_role(src_role.all_permission_statements(), target_role.arn):
            cross = (target_role.account_id is None) or (
                src_role.account_id != target_role.account_id
            )
            graph.add_edge(
                GraphEdge(
                    source=src_role.arn,
                    target=target_role.arn,
                    kind="can-assume",
                    cross_account=cross,
                    conditions=conditions,
                    metadata={"inferred_from_identity_policy": True},
                )
            )
