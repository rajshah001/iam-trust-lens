"""Report renderers for iam-trust-lens (table, markdown, json, sarif, html)."""

from __future__ import annotations

from iam_trust_lens.model import ScanResult
from iam_trust_lens.report.html import render_html
from iam_trust_lens.report.json_report import render_json
from iam_trust_lens.report.sarif import render_sarif
from iam_trust_lens.report.text import render_markdown, render_table

SUPPORTED_FORMATS = ("table", "json", "sarif", "md", "html")


def render_report(result: ScanResult, fmt: str) -> str:
    """Render a ScanResult in the requested format."""
    normalized = fmt.strip().lower()
    if normalized == "table":
        return render_table(result)
    if normalized == "md":
        return render_markdown(result)
    if normalized == "json":
        return render_json(result)
    if normalized == "sarif":
        return render_sarif(result)
    if normalized == "html":
        return render_html(result)
    raise ValueError(
        f"Unsupported output format '{fmt}'. Expected one of: {', '.join(SUPPORTED_FORMATS)}"
    )


__all__ = [
    "SUPPORTED_FORMATS",
    "render_html",
    "render_json",
    "render_markdown",
    "render_report",
    "render_sarif",
    "render_table",
]
