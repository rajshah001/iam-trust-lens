"""Terminal table and GitHub-flavored Markdown report renderers."""

from __future__ import annotations

import textwrap

from iam_trust_lens import __version__
from iam_trust_lens.model import RuleMetadata, ScanResult


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_table(result: ScanResult) -> str:
    """Render a human-readable ASCII summary and findings table for terminals."""
    ds = result.dataset
    graph = result.graph
    counts = result.findings_by_severity()
    cross_edges = graph.cross_account_edges()

    lines: list[str] = [
        f"iam-trust-lens v{__version__} (offline IAM trust & escalation report)",
        "=" * 78,
        (
            f"Files: {len(ds.source_files)} | "
            f"Accounts: {len(ds.account_ids)} | "
            f"Users: {len(ds.users)} | "
            f"Groups: {len(ds.groups)} | "
            f"Roles: {len(ds.roles)}"
        ),
        (
            f"Graph: {len(graph.nodes)} nodes, {len(graph.edges)} edges "
            f"({len(cross_edges)} cross-account/external)"
        ),
        (
            f"Findings: {len(result.findings)} total "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})"
        ),
        "-" * 78,
    ]

    if not result.findings:
        lines.append("No findings detected.")
    else:
        header = f"{'SEVERITY':<9} {'RULE':<8} {'RESOURCE':<32} SUMMARY"
        lines.append(header)
        lines.append("-" * 78)
        for finding in result.findings:
            res_label = finding.resource_name
            if len(res_label) > 31:
                res_label = res_label[:28] + "..."
            wrapped = textwrap.wrap(finding.message, width=54) or [""]
            lines.append(
                f"{finding.severity.value:<9} {finding.rule_id:<8} {res_label:<32} {wrapped[0]}"
            )
            for cont in wrapped[1:]:
                lines.append(f"{'':<51} {cont}")
            lines.append(f"  Resource ARN : {finding.resource_arn}")
            if finding.principal:
                lines.append(f"  Principal    : {finding.principal}")
            rem_lines = textwrap.wrap(finding.remediation, width=62)
            lines.append(f"  Remediation  : {rem_lines[0]}")
            for cont in rem_lines[1:]:
                lines.append(f"                 {cont}")
            lines.append("")

    if result.conditional_skips:
        lines.append("-" * 78)
        lines.append(
            f"Conditional Escalation Verbs Skipped ({len(result.conditional_skips)} "
            "statement(s) skipped by ITL0005 because a Condition is present):"
        )
        for skip in result.conditional_skips:
            via = f" [via group {skip.via_group}]" if skip.via_group else ""
            sid = f" (Sid={skip.statement_sid})" if skip.statement_sid else ""
            entity_tag = f"{skip.entity_type}/{skip.entity_name}{via}"
            lines.append(
                f"  - {entity_tag} | policy={skip.policy_name}{sid} | "
                f"verbs={', '.join(skip.verbs)} | conditions={', '.join(skip.condition_keys)}"
            )

    if ds.parse_warnings:
        lines.append("-" * 78)
        lines.append("Warnings:")
        for warning in ds.parse_warnings:
            lines.append(f"  ! {warning}")

    return "\n".join(lines).rstrip() + "\n"


def render_markdown(result: ScanResult) -> str:
    """Render a GitHub-flavored Markdown report."""
    ds = result.dataset
    graph = result.graph
    counts = result.findings_by_severity()
    cross_edges = graph.cross_account_edges()

    lines: list[str] = [
        "# IAM Trust Lens Report",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Files scanned | {len(ds.source_files)} |",
        f"| Accounts discovered | {len(ds.account_ids)} |",
        f"| Users / Groups / Roles | {len(ds.users)} / {len(ds.groups)} / {len(ds.roles)} |",
        f"| Trust graph nodes / edges | {len(graph.nodes)} / {len(graph.edges)} |",
        f"| Cross-account / external edges | {len(cross_edges)} |",
        f"| CRITICAL findings | {counts['CRITICAL']} |",
        f"| HIGH findings | {counts['HIGH']} |",
        f"| MEDIUM findings | {counts['MEDIUM']} |",
        f"| LOW findings | {counts['LOW']} |",
        f"| Total findings | {len(result.findings)} |",
        "",
        "## Findings",
        "",
    ]

    if not result.findings:
        lines.append("No findings detected.")
    else:
        lines.append("| Severity | Rule | Resource | Principal | Summary | Remediation |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for finding in result.findings:
            principal_cell = _md_escape(finding.principal or "-")
            lines.append(
                f"| **{finding.severity.value}** | `{finding.rule_id}` | "
                f"`{_md_escape(finding.resource_arn)}` | `{principal_cell}` | "
                f"{_md_escape(finding.message)} | {_md_escape(finding.remediation)} |"
            )

    if cross_edges:
        lines.extend(
            [
                "",
                "## Cross-Account & External Trust Edges",
                "",
                "| Source | Edge | Target |",
                "| --- | --- | --- |",
            ]
        )
        for edge in sorted(cross_edges, key=lambda e: (e.source, e.target)):
            lines.append(
                f"| `{_md_escape(edge.source)}` | `{edge.kind}` | `{_md_escape(edge.target)}` |"
            )

    if result.conditional_skips:
        lines.extend(
            [
                "",
                "## Conditional Escalation Verbs Skipped (ITL0005)",
                "",
                "The following statements grant escalation verbs on `Resource: *` but were "
                "skipped because a `Condition` block is present:",
                "",
                "| Entity | Policy | Verbs | Condition Keys |",
                "| --- | --- | --- | --- |",
            ]
        )
        for skip in result.conditional_skips:
            entity_label = f"{skip.entity_type}/{skip.entity_name}"
            if skip.via_group:
                entity_label += f" (via {skip.via_group})"
            lines.append(
                f"| `{_md_escape(entity_label)}` | `{_md_escape(skip.policy_name)}` | "
                f"`{_md_escape(', '.join(skip.verbs))}` | "
                f"`{_md_escape(', '.join(skip.condition_keys))}` |"
            )

    lines.append("")
    return "\n".join(lines)


def render_rules_table(rules: list[RuleMetadata]) -> str:
    """Render the rule catalog as a clean terminal table."""
    lines = [
        f"{'RULE':<8} {'SEVERITY':<9} TITLE",
        "-" * 78,
    ]
    for rule in rules:
        lines.append(f"{rule.rule_id:<8} {rule.severity.value:<9} {rule.title}")
        for prefix, body in (("Rationale  ", rule.rationale), ("Remediation", rule.remediation)):
            wrapped = textwrap.wrap(body, width=62)
            lines.append(f"  {prefix}: {wrapped[0]}")
            for cont in wrapped[1:]:
                lines.append(f"               {cont}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_rules_markdown(rules: list[RuleMetadata]) -> str:
    """Render the rule catalog as a Markdown table."""
    lines = [
        "| Rule | Severity | Title | Remediation |",
        "| --- | --- | --- | --- |",
    ]
    for rule in rules:
        lines.append(
            f"| `{rule.rule_id}` | **{rule.severity.value}** | "
            f"{_md_escape(rule.title)} | {_md_escape(rule.remediation)} |"
        )
    return "\n".join(lines) + "\n"
