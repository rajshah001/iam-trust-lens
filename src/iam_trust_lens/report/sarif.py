"""SARIF 2.1.0 report renderer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iam_trust_lens import __version__
from iam_trust_lens.model import ScanResult
from iam_trust_lens.rules import list_rules

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://github.com/rajshah001/iam-trust-lens"


def _normalize_artifact_uri(source_file: str) -> str:
    if not source_file:
        return "iam-export.json"
    path = Path(source_file)
    try:
        rel = path.resolve().relative_to(Path.cwd().resolve())
        return rel.as_posix()
    except ValueError:
        return path.as_posix()


def build_sarif_payload(result: ScanResult) -> dict[str, Any]:
    """Construct a SARIF 2.1.0 compliant dictionary."""
    catalog = list_rules()
    rule_index_by_id = {rule.rule_id: idx for idx, rule in enumerate(catalog)}

    sarif_rules: list[dict[str, Any]] = []
    for rule in catalog:
        sarif_rules.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.rationale},
                "help": {
                    "text": f"{rule.rationale}\n\nRemediation: {rule.remediation}",
                    "markdown": f"{rule.rationale}\n\n**Remediation:** {rule.remediation}",
                },
                "defaultConfiguration": {"level": rule.severity.sarif_level},
                "properties": {
                    "security-severity": rule.severity.sarif_security_severity,
                    "precision": "high",
                    "tags": ["security", "aws", "iam", "trust-policy"],
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for finding in result.findings:
        artifact_uri = _normalize_artifact_uri(finding.source_file)
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index_by_id[finding.rule_id],
                "level": finding.severity.sarif_level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                        },
                        "logicalLocations": [
                            {
                                "name": finding.resource_name,
                                "fullyQualifiedName": finding.resource_arn,
                                "kind": finding.resource_type,
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "resourceArn": finding.resource_arn,
                    "principal": finding.principal,
                    "accountId": finding.account_id,
                    "remediation": finding.remediation,
                    "evidence": finding.evidence,
                },
            }
        )

    notifications: list[dict[str, Any]] = []
    for skip in result.conditional_skips:
        notifications.append(
            {
                "level": "note",
                "message": {
                    "text": (
                        f"ITL0005 skipped conditional escalation verb(s) "
                        f"{', '.join(skip.verbs)} on {skip.entity_type} '{skip.entity_name}' "
                        f"(policy '{skip.policy_name}', conditions: "
                        f"{', '.join(skip.condition_keys)})."
                    )
                },
                "associatedRule": {"id": "ITL0005", "index": rule_index_by_id["ITL0005"]},
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iam-trust-lens",
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": notifications,
                    }
                ],
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    """Render a ScanResult as a SARIF 2.1.0 JSON string."""
    return json.dumps(build_sarif_payload(result), indent=2) + "\n"
