"""Structured JSON report renderer."""

from __future__ import annotations

import json
from typing import Any

from iam_trust_lens import __version__
from iam_trust_lens.model import RuleMetadata, ScanResult


def build_json_payload(result: ScanResult) -> dict[str, Any]:
    """Build the JSON-serializable report dictionary."""
    ds = result.dataset
    graph = result.graph
    return {
        "tool": {
            "name": "iam-trust-lens",
            "version": __version__,
        },
        "summary": {
            "files_scanned": list(ds.source_files),
            "accounts": sorted(ds.account_ids),
            "counts": {
                "users": len(ds.users),
                "groups": len(ds.groups),
                "roles": len(ds.roles),
                "graph_nodes": len(graph.nodes),
                "graph_edges": len(graph.edges),
                "cross_account_edges": len(graph.cross_account_edges()),
            },
            "findings_by_severity": result.findings_by_severity(),
            "total_findings": len(result.findings),
            "conditional_skips": len(result.conditional_skips),
        },
        "findings": [f.to_dict() for f in result.findings],
        "conditional_skips": [s.to_dict() for s in result.conditional_skips],
        "graph": graph.to_dict(),
        "warnings": list(ds.parse_warnings),
    }


def render_json(result: ScanResult) -> str:
    """Render a ScanResult as pretty-printed JSON."""
    return json.dumps(build_json_payload(result), indent=2, sort_keys=False) + "\n"


def render_rules_json(rules: list[RuleMetadata]) -> str:
    """Render the rule catalog as JSON."""
    payload = [
        {
            "rule_id": r.rule_id,
            "severity": r.severity.value,
            "title": r.title,
            "rationale": r.rationale,
            "remediation": r.remediation,
        }
        for r in rules
    ]
    return json.dumps(payload, indent=2) + "\n"
