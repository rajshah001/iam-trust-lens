"""Single-file self-contained offline HTML report renderer with inline SVG trust graph."""

from __future__ import annotations

import html
from typing import Any

from iam_trust_lens import __version__
from iam_trust_lens.graph import GraphNode, TrustGraph
from iam_trust_lens.model import ScanResult


def _esc(value: Any) -> str:
    """HTML-escape any dynamic value including quotes."""
    return html.escape(str(value), quote=True)


def _truncate(text: str, limit: int = 26) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _node_column(kind: str) -> int:
    if kind in {"external_account", "federated", "aws_service"}:
        return 0
    if kind == "user":
        return 1
    if kind == "group":
        return 2
    return 3  # role


def _node_colors(node: GraphNode) -> tuple[str, str]:
    """Return (fill, stroke) hex colors based on node kind and severity metadata."""
    max_sev = node.metadata.get("max_severity")
    if max_sev == "CRITICAL":
        return ("#fee2e2", "#b91c1c")
    if max_sev == "HIGH":
        return ("#ffedd5", "#c2410c")
    if max_sev == "MEDIUM":
        return ("#fef9c3", "#a16207")
    palette = {
        "external_account": ("#fef2f2", "#dc2626"),
        "federated": ("#f3e8ff", "#7e22ce"),
        "aws_service": ("#e0f2fe", "#0369a1"),
        "user": ("#ecfdf5", "#047857"),
        "group": ("#eef2ff", "#4338ca"),
        "role": ("#f1f5f9", "#334155"),
    }
    return palette.get(node.kind, ("#f8fafc", "#475569"))


def _render_svg_graph(graph: TrustGraph) -> str:
    """Render a layered left-to-right inline SVG trust graph with full HTML escaping."""
    if not graph.nodes:
        return '<p class="muted">No IAM principals or trust edges to visualize.</p>'

    columns: dict[int, list[GraphNode]] = {0: [], 1: [], 2: [], 3: []}
    for node in sorted(graph.nodes.values(), key=lambda n: (n.kind, n.label, n.id)):
        columns[_node_column(node.kind)].append(node)

    active_cols = [col for col in (0, 1, 2, 3) if columns[col]]
    col_x_map = {col: 30 + idx * 260 for idx, col in enumerate(active_cols)}
    box_w = 200
    box_h = 46
    row_gap = 66
    top_pad = 44

    max_rows = max((len(columns[c]) for c in active_cols), default=1)
    svg_w = max(620, 60 + len(active_cols) * 260)
    svg_h = max(200, top_pad + max_rows * row_gap + 30)

    col_titles = {
        0: "External / Service / Federated",
        1: "IAM Users",
        2: "IAM Groups",
        3: "IAM Roles",
    }

    positions: dict[str, tuple[int, int]] = {}
    parts: list[str] = [
        f'<svg viewBox="0 0 {svg_w} {svg_h}" width="100%" '
        f'style="max-width:{svg_w}px;height:auto;background:#ffffff;border:1px solid #e2e8f0;'
        'border-radius:8px;" role="img" aria-label="IAM Trust Graph">',
        "  <defs>",
        '    <marker id="arrow-internal" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />',
        "    </marker>",
        '    <marker id="arrow-external" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '      <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626" />',
        "    </marker>",
        "  </defs>",
    ]

    for col in active_cols:
        x = col_x_map[col]
        parts.append(
            f'  <text x="{x + box_w // 2}" y="24" text-anchor="middle" '
            'font-size="12" font-weight="700" fill="#334155">'
            f"{_esc(col_titles[col])}</text>"
        )
        for row_idx, node in enumerate(columns[col]):
            y = top_pad + row_idx * row_gap
            positions[node.id] = (x, y)

    # Render edges underneath nodes.
    for edge in sorted(graph.edges, key=lambda e: (e.kind, e.source, e.target)):
        src_pos = positions.get(edge.source)
        dst_pos = positions.get(edge.target)
        if src_pos is None or dst_pos is None:
            continue
        sx, sy = src_pos
        dx, dy = dst_pos
        if sx < dx:
            x1, y1 = sx + box_w, sy + box_h // 2
            x2, y2 = dx, dy + box_h // 2
            cx1, cx2 = x1 + (x2 - x1) * 0.45, x2 - (x2 - x1) * 0.45
        elif sx > dx:
            x1, y1 = sx, sy + box_h // 2
            x2, y2 = dx + box_w, dy + box_h // 2
            cx1, cx2 = x1 - (x1 - x2) * 0.45, x2 + (x1 - x2) * 0.45
        else:
            # Same-column edge (e.g., role-to-role chaining) arcs on the right side.
            x1, y1 = sx + box_w, sy + box_h // 2
            x2, y2 = dx + box_w, dy + box_h // 2
            cx1 = x1 + 48
            cx2 = x2 + 48

        stroke = "#dc2626" if edge.cross_account else "#64748b"
        dash = ' stroke-dasharray="5,4"' if edge.kind == "member-of" else ""
        marker = "url(#arrow-external)" if edge.cross_account else "url(#arrow-internal)"
        title_txt = _esc(f"{edge.source} --({edge.kind})--> {edge.target}")
        parts.append(
            f'  <path d="M {x1} {y1} C {cx1:.1f} {y1}, {cx2:.1f} {y2}, {x2} {y2}" '
            f'fill="none" stroke="{stroke}" stroke-width="1.75"{dash} marker-end="{marker}">'
            f"<title>{title_txt}</title></path>"
        )

    # Render nodes on top of edges.
    for col in active_cols:
        for node in columns[col]:
            x, y = positions[node.id]
            fill, stroke = _node_colors(node)
            label = _esc(_truncate(node.label, 25))
            sub_bits = [node.kind]
            if node.metadata.get("finding_ids"):
                sub_bits.append(",".join(node.metadata["finding_ids"]))
            sub_label = _esc(_truncate(" | ".join(sub_bits), 28))
            full_tip = _esc(f"{node.kind}: {node.id}")
            parts.append(
                f"  <g><title>{full_tip}</title>"
                f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="7" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="1.6" />'
                f'<text x="{x + 10}" y="{y + 19}" font-size="12" font-weight="600" '
                f'fill="#0f172a">{label}</text>'
                f'<text x="{x + 10}" y="{y + 35}" font-size="10" fill="#475569">'
                f"{sub_label}</text></g>"
            )

    parts.append("</svg>")
    return "\n".join(parts)


def render_html(result: ScanResult) -> str:
    """Render a single self-contained offline HTML report with all dynamic text escaped."""
    ds = result.dataset
    graph = result.graph
    counts = result.findings_by_severity()
    cross_count = len(graph.cross_account_edges())

    findings_rows: list[str] = []
    for finding in result.findings:
        sev_cls = finding.severity.value.lower()
        sev_badge = (
            f'<span class="badge badge-{_esc(sev_cls)}">{_esc(finding.severity.value)}</span>'
        )
        findings_rows.append(
            "<tr>"
            f"<td>{sev_badge}</td>"
            f"<td><code>{_esc(finding.rule_id)}</code></td>"
            f"<td><strong>{_esc(finding.resource_name)}</strong><br>"
            f'<span class="mono small">{_esc(finding.resource_arn)}</span></td>'
            f"<td><code>{_esc(finding.principal or '-')}</code></td>"
            f"<td>{_esc(finding.message)}</td>"
            f"<td>{_esc(finding.remediation)}</td>"
            "</tr>"
        )

    if findings_rows:
        findings_section = (
            "<table><thead><tr>"
            "<th>Severity</th><th>Rule</th><th>Resource</th>"
            "<th>Principal</th><th>Details</th><th>Remediation</th>"
            "</tr></thead><tbody>" + "".join(findings_rows) + "</tbody></table>"
        )
    else:
        findings_section = '<p class="ok-box">No findings detected across scanned IAM exports.</p>'

    edge_rows: list[str] = []
    sorted_edges = sorted(
        graph.edges, key=lambda e: (not e.cross_account, e.kind, e.source, e.target)
    )
    for edge in sorted_edges:
        src_node = graph.nodes.get(edge.source)
        dst_node = graph.nodes.get(edge.target)
        src_label = src_node.label if src_node else edge.source
        dst_label = dst_node.label if dst_node else edge.target
        scope_badge = (
            '<span class="badge badge-high">external</span>'
            if edge.cross_account
            else '<span class="badge badge-low">internal</span>'
        )
        cond_keys = sorted({k for km in edge.conditions.values() for k in km})
        cond_text = ", ".join(cond_keys) if cond_keys else "-"
        src_cell = (
            f"<strong>{_esc(src_label)}</strong><br>"
            f'<span class="mono small">{_esc(edge.source)}</span>'
        )
        dst_cell = (
            f"<strong>{_esc(dst_label)}</strong><br>"
            f'<span class="mono small">{_esc(edge.target)}</span>'
        )
        edge_rows.append(
            "<tr>"
            f"<td>{src_cell}</td>"
            f"<td><code>{_esc(edge.kind)}</code></td>"
            f"<td>{dst_cell}</td>"
            f"<td>{scope_badge}</td>"
            f"<td><code>{_esc(cond_text)}</code></td>"
            "</tr>"
        )

    if edge_rows:
        adjacency_section = (
            "<table><thead><tr>"
            "<th>Source Principal</th><th>Edge</th><th>Target</th>"
            "<th>Scope</th><th>Conditions</th>"
            "</tr></thead><tbody>" + "".join(edge_rows) + "</tbody></table>"
        )
    else:
        adjacency_section = '<p class="muted">No trust or membership edges recorded.</p>'

    skips_section = ""
    if result.conditional_skips:
        skip_rows = []
        for skip in result.conditional_skips:
            entity_display = f"{skip.entity_type}/{skip.entity_name}"
            if skip.via_group:
                entity_display += f" (via {skip.via_group})"
            skip_rows.append(
                "<tr>"
                f"<td><code>{_esc(entity_display)}</code></td>"
                f"<td><code>{_esc(skip.policy_name)}</code></td>"
                f"<td><code>{_esc(', '.join(skip.verbs))}</code></td>"
                f"<td><code>{_esc(', '.join(skip.condition_keys))}</code></td>"
                "</tr>"
            )
        skips_section = (
            "<section>"
            "<h2>Conditional Escalation Verbs Skipped (ITL0005)</h2>"
            '<p class="muted">Statements granting escalation verbs on <code>Resource: *</code> '
            "with a <code>Condition</code> block were skipped and are listed below for review.</p>"
            "<table><thead><tr>"
            "<th>Entity</th><th>Policy</th><th>Skipped Verbs</th><th>Condition Keys</th>"
            "</tr></thead><tbody>" + "".join(skip_rows) + "</tbody></table>"
            "</section>"
        )

    svg_graph = _render_svg_graph(graph)
    files_list = ", ".join(_esc(f) for f in ds.source_files)
    accounts_list = ", ".join(_esc(a) for a in sorted(ds.account_ids)) or "N/A"
    entity_summary = f"{len(ds.roles)} / {len(ds.users)} / {len(ds.groups)}"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>IAM Trust Lens Report</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --card: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    header {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px 24px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0 0 6px 0; font-size: 1.5rem; }}
    h2 {{ margin: 0 0 12px 0; font-size: 1.15rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .stat {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .stat-label {{
      font-size: 0.78rem;
      text-transform: uppercase;
      color: var(--muted);
      letter-spacing: 0.04em;
    }}
    .stat-value {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
    section {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px 24px;
      margin-bottom: 20px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ background: #f1f5f9; font-weight: 600; color: #334155; }}
    code, .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.84rem;
    }}
    .small {{ font-size: 0.78rem; color: var(--muted); word-break: break-all; }}
    .muted {{ color: var(--muted); }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
    }}
    .badge-critical {{ background: #fee2e2; color: #991b1b; }}
    .badge-high {{ background: #ffedd5; color: #9a3412; }}
    .badge-medium {{ background: #fef9c3; color: #854d0e; }}
    .badge-low {{ background: #e0f2fe; color: #075985; }}
    .ok-box {{
      background: #ecfdf5;
      color: #065f46;
      border: 1px solid #a7f3d0;
      border-radius: 8px;
      padding: 12px 16px;
      font-weight: 600;
    }}
    .legend {{ font-size: 0.82rem; color: var(--muted); margin-bottom: 10px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>IAM Trust Lens Report</h1>
      <div class="meta">
        Generated offline by <code>iam-trust-lens</code> v{_esc(__version__)} &middot;
        Accounts: <code>{accounts_list}</code> &middot;
        Inputs: <code>{files_list}</code>
      </div>
    </header>

    <div class="stats">
      <div class="stat">
        <div class="stat-label">Critical</div>
        <div class="stat-value">{counts["CRITICAL"]}</div>
      </div>
      <div class="stat">
        <div class="stat-label">High</div>
        <div class="stat-value">{counts["HIGH"]}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Medium</div>
        <div class="stat-value">{counts["MEDIUM"]}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Low</div>
        <div class="stat-value">{counts["LOW"]}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Roles / Users / Groups</div>
        <div class="stat-value">{entity_summary}</div>
      </div>
      <div class="stat">
        <div class="stat-label">External Edges</div>
        <div class="stat-value">{cross_count}</div>
      </div>
    </div>

    <section>
      <h2>Findings ({len(result.findings)})</h2>
      {findings_section}
    </section>

    <section>
      <h2>Trust &amp; Membership Graph</h2>
      <div class="legend">
        Red edges indicate cross-account or external trust; dashed edges indicate group
        membership; solid gray edges indicate internal trust.
      </div>
      {svg_graph}
    </section>

    <section>
      <h2>Trust Adjacency List ({len(graph.edges)} edges)</h2>
      {adjacency_section}
    </section>

    {skips_section}
  </div>
</body>
</html>
"""
