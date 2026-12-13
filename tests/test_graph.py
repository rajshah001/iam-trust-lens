"""Offline tests for IAM trust and membership graph construction."""

from __future__ import annotations

import json
from pathlib import Path

from iam_trust_lens.graph import build_trust_graph
from iam_trust_lens.loader import load_paths

FIXTURES = Path(__file__).parent / "fixtures" / "authz"


def test_graph_contains_all_expected_node_kinds_from_risky_fixture() -> None:
    dataset = load_paths([FIXTURES / "risky.json"])
    graph = build_trust_graph(dataset)

    kinds = {node.kind for node in graph.nodes.values()}
    assert {"user", "group", "role", "external_account", "aws_service", "federated"}.issubset(kinds)

    member_edges = [e for e in graph.edges if e.kind == "member-of"]
    assert any(
        e.source == "arn:aws:iam::111122223333:user/ci-admin"
        and e.target == "arn:aws:iam::111122223333:group/PlatformEscalators"
        for e in member_edges
    )

    assume_edges = [e for e in graph.edges if e.kind == "can-assume"]
    assert any(
        e.source == "wildcard:*"
        and e.target == "arn:aws:iam::111122223333:role/PublicWildcardAdmin"
        and e.cross_account
        for e in assume_edges
    )
    assert any(
        e.source == "service:codebuild.amazonaws.com"
        and e.target == "arn:aws:iam::111122223333:role/ConditionalBuilderRole"
        and not e.cross_account
        for e in assume_edges
    )
    assert any(
        e.source.startswith("federated:")
        and e.target == "arn:aws:iam::111122223333:role/BroadGitHubOIDCRole"
        and e.cross_account
        for e in assume_edges
    )


def test_graph_builds_two_account_cross_account_user_group_role_paths() -> None:
    dataset = load_paths([FIXTURES / "account_a.json", FIXTURES / "account_b.json"])
    graph = build_trust_graph(dataset)

    bob = "arn:aws:iam::222233334444:user/bob"
    ops_group = "arn:aws:iam::222233334444:group/CrossAccountOps"
    relay_role = "arn:aws:iam::222233334444:role/RelayRole"
    break_glass = "arn:aws:iam::333344445555:role/ProdBreakGlass"
    data_reader = "arn:aws:iam::333344445555:role/ProdDataReader"

    edge_triples = {(e.source, e.kind, e.target, e.cross_account) for e in graph.edges}
    assert (bob, "member-of", ops_group, False) in edge_triples
    assert (ops_group, "can-assume", break_glass, True) in edge_triples
    assert (relay_role, "can-assume", data_reader, True) in edge_triples

    inbound = graph.find_inbound_paths(break_glass)
    assert [bob, ops_group, break_glass] in inbound


def test_graph_creates_placeholder_for_unlisted_user_group(tmp_path: Path) -> None:
    dump = tmp_path / "missing_group.json"
    dump.write_text(
        json.dumps(
            {
                "UserDetailList": [
                    {
                        "UserName": "orphan",
                        "Arn": "arn:aws:iam::111122223333:user/orphan",
                        "GroupList": ["GhostGroup"],
                    }
                ],
                "GroupDetailList": [],
                "RoleDetailList": [],
            }
        ),
        encoding="utf-8",
    )
    graph = build_trust_graph(load_paths([dump]))
    ghost_id = "arn:aws:iam::111122223333:group/GhostGroup"
    assert ghost_id in graph.nodes
    assert graph.nodes[ghost_id].metadata["placeholder"] is True
    assert any(
        e.source == "arn:aws:iam::111122223333:user/orphan"
        and e.target == ghost_id
        and e.kind == "member-of"
        for e in graph.edges
    )


def test_graph_handles_role_assumption_cycles_without_infinite_loop(tmp_path: Path) -> None:
    dump = tmp_path / "cycle.json"
    dump.write_text(
        json.dumps(
            {
                "RoleDetailList": [
                    {
                        "RoleName": "RoleA",
                        "Arn": "arn:aws:iam::111122223333:role/RoleA",
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "arn:aws:iam::111122223333:role/RoleB"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        },
                    },
                    {
                        "RoleName": "RoleB",
                        "Arn": "arn:aws:iam::111122223333:role/RoleB",
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "arn:aws:iam::111122223333:role/RoleA"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    graph = build_trust_graph(load_paths([dump]))
    role_a = "arn:aws:iam::111122223333:role/RoleA"
    role_b = "arn:aws:iam::111122223333:role/RoleB"

    reachable = graph.find_reachable_roles(role_a)
    assert reachable == {role_b: [role_a, role_b]}
    inbound = graph.find_inbound_paths(role_a)
    assert [role_b, role_a] in inbound
