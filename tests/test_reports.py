"""Offline tests for SARIF 2.1.0, HTML escaping, JSON, table, and Markdown reports."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from iam_trust_lens.loader import load_paths
from iam_trust_lens.report import render_report
from iam_trust_lens.rules import analyze

FIXTURES = Path(__file__).parent / "fixtures" / "authz"
FIXED_NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)


def test_sarif_2_1_0_schema_shape() -> None:
    result = analyze(load_paths([FIXTURES / "risky.json"]), now=FIXED_NOW)
    sarif_text = render_report(result, "sarif")
    sarif = json.loads(sarif_text)

    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "iam-trust-lens"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids == {f"ITL000{i}" for i in range(1, 8)}

    results = run["results"]
    assert len(results) == len(result.findings)
    for item in results:
        assert item["ruleId"] in rule_ids
        assert isinstance(item["ruleIndex"], int)
        assert item["level"] in {"error", "warning", "note"}
        assert isinstance(item["message"]["text"], str) and item["message"]["text"]
        assert isinstance(item["locations"], list) and len(item["locations"]) >= 1
        loc = item["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"]
        assert loc["logicalLocations"][0]["fullyQualifiedName"]

    # Conditional skips must be surfaced in SARIF invocations notifications.
    invocations = run["invocations"]
    assert invocations[0]["executionSuccessful"] is True
    assert any(
        "ConditionalBuilderRole" in note["message"]["text"]
        for note in invocations[0]["toolExecutionNotifications"]
    )


def test_html_report_is_self_contained_and_escapes_xss_principals(tmp_path: Path) -> None:
    xss_role = 'Evil<script>alert("role")</script>'
    xss_principal = '"><img src=x onerror=alert(1)>'
    xss_user = "bob&<svg/onload=alert(2)>"
    xss_group = "Grp'\"<b>bold</b>"

    dump = tmp_path / "xss.json"
    dump.write_text(
        json.dumps(
            {
                "UserDetailList": [
                    {
                        "UserName": xss_user,
                        "Arn": f"arn:aws:iam::111122223333:user/{xss_user}",
                        "GroupList": [xss_group],
                    }
                ],
                "GroupDetailList": [
                    {
                        "GroupName": xss_group,
                        "Arn": f"arn:aws:iam::111122223333:group/{xss_group}",
                        "GroupPolicyList": [
                            {
                                "PolicyName": "Pol<script>x</script>",
                                "PolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": "iam:CreateAccessKey",
                                            "Resource": "*",
                                        }
                                    ],
                                },
                            }
                        ],
                    }
                ],
                "RoleDetailList": [
                    {
                        "RoleName": xss_role,
                        "Arn": f"arn:aws:iam::111122223333:role/{xss_role}",
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Federated": xss_principal},
                                    "Action": "sts:AssumeRoleWithWebIdentity",
                                }
                            ],
                        },
                        "RoleLastUsed": {},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = analyze(load_paths([dump]), now=FIXED_NOW)
    html_out = render_report(result, "html")

    assert "<!DOCTYPE html>" in html_out
    assert "<svg " in html_out
    # Self-contained: no external CDN script or stylesheet tags.
    assert not re.search(r"<(script|link)[^>]+https?://", html_out, re.IGNORECASE)
    # Zero unescaped injected tags anywhere in HTML or inline SVG.
    assert "<script>" not in html_out
    assert "<img " not in html_out
    assert "<svg/onload=" not in html_out
    assert "<b>bold</b>" not in html_out
    # Escaped equivalents are safely present.
    assert "&lt;script&gt;alert(&quot;role&quot;)&lt;/script&gt;" in html_out
    assert "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in html_out


def test_json_table_and_markdown_reports_include_findings_and_conditional_skips() -> None:
    result = analyze(load_paths([FIXTURES / "risky.json"]), now=FIXED_NOW)

    json_payload = json.loads(render_report(result, "json"))
    assert json_payload["summary"]["total_findings"] == len(result.findings)
    assert len(json_payload["graph"]["nodes"]) > 0
    assert len(json_payload["conditional_skips"]) == 1

    table_out = render_report(result, "table")
    assert "ITL0006" in table_out
    assert "Conditional Escalation Verbs Skipped" in table_out
    assert "ConditionalBuilderRole" in table_out

    md_out = render_report(result, "md")
    assert "# IAM Trust Lens Report" in md_out
    assert "`ITL0006`" in md_out
    assert "Conditional Escalation Verbs Skipped" in md_out
