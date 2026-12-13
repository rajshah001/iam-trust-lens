"""Offline CLI tests covering exit codes, flags, formats, and error paths."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from iam_trust_lens import __version__
from iam_trust_lens.cli import main

FIXTURES = Path(__file__).parent / "fixtures" / "authz"


def test_cli_version_and_rules_subcommands() -> None:
    runner = CliRunner()

    ver = runner.invoke(main, ["--version"])
    assert ver.exit_code == 0
    assert __version__ in ver.output

    rules_table = runner.invoke(main, ["rules"])
    assert rules_table.exit_code == 0
    for idx in range(1, 8):
        assert f"ITL000{idx}" in rules_table.output

    rules_json = runner.invoke(main, ["rules", "--format", "json"])
    assert rules_json.exit_code == 0
    parsed = json.loads(rules_json.output)
    assert len(parsed) == 7

    rules_md = runner.invoke(main, ["rules", "--format", "md"])
    assert rules_md.exit_code == 0
    assert "| `ITL0001` |" in rules_md.output


def test_cli_scan_clean_exits_zero_at_low_threshold() -> None:
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(FIXTURES / "clean.json"), "--fail-on", "LOW"])
    assert res.exit_code == 0
    assert "No findings detected." in res.output


def test_cli_scan_risky_exits_one_and_writes_all_formats(tmp_path: Path) -> None:
    runner = CliRunner()
    for fmt, ext in [
        ("table", "txt"),
        ("json", "json"),
        ("sarif", "sarif"),
        ("md", "md"),
        ("html", "html"),
    ]:
        out_path = tmp_path / f"report.{ext}"
        res = runner.invoke(
            main,
            [
                "scan",
                str(FIXTURES / "risky.json"),
                "--format",
                fmt,
                "--out",
                str(out_path),
            ],
        )
        assert res.exit_code == 1
        assert out_path.is_file()
        content = out_path.read_text(encoding="utf-8")
        assert content.strip()
        if fmt == "sarif":
            data = json.loads(content)
            assert data["version"] == "2.1.0"
        elif fmt == "html":
            assert "<svg " in content


def test_cli_fail_on_threshold_gating(tmp_path: Path) -> None:
    # Fixture with ONLY a MEDIUM finding (ITL0004).
    med_only = tmp_path / "med.json"
    med_only.write_text(
        json.dumps(
            {
                "RoleDetailList": [
                    {
                        "RoleName": "TypoOnly",
                        "Arn": "arn:aws:iam::111122223333:role/TypoOnly",
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Service": "ec2.amazonaws.co"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()

    res_high = runner.invoke(main, ["scan", str(med_only), "--fail-on", "HIGH"])
    assert res_high.exit_code == 0

    res_med = runner.invoke(main, ["scan", str(med_only), "--fail-on", "MEDIUM"])
    assert res_med.exit_code == 1

    res_low = runner.invoke(main, ["scan", str(med_only), "--fail-on", "LOW"])
    assert res_low.exit_code == 1


def test_cli_trusted_account_and_org_accounts_file(tmp_path: Path) -> None:
    runner = CliRunner()

    # Without trusted account, account_a -> account_b ProdBreakGlass triggers ITL0002.
    res_untrusted = runner.invoke(
        main,
        [
            "scan",
            str(FIXTURES / "account_a.json"),
            str(FIXTURES / "account_b.json"),
            "--format",
            "json",
        ],
    )
    assert res_untrusted.exit_code == 1
    data_untrusted = json.loads(res_untrusted.output)
    assert any(f["rule_id"] == "ITL0002" for f in data_untrusted["findings"])

    # Passing --trusted-account 222233334444 removes ITL0002.
    res_trusted = runner.invoke(
        main,
        [
            "scan",
            str(FIXTURES / "account_a.json"),
            str(FIXTURES / "account_b.json"),
            "--trusted-account",
            "222233334444",
            "--format",
            "json",
        ],
    )
    data_trusted = json.loads(res_trusted.output)
    assert not any(f["rule_id"] == "ITL0002" for f in data_trusted["findings"])

    # Passing --org-accounts-file removes ITL0002 as well.
    org_file = tmp_path / "org.txt"
    org_file.write_text("222233334444\n333344445555\n", encoding="utf-8")
    res_org = runner.invoke(
        main,
        [
            "scan",
            str(FIXTURES / "account_a.json"),
            str(FIXTURES / "account_b.json"),
            "--org-accounts-file",
            str(org_file),
            "--format",
            "json",
        ],
    )
    data_org = json.loads(res_org.output)
    assert not any(f["rule_id"] == "ITL0002" for f in data_org["findings"])


def test_cli_fail_on_empty_and_exit_code_2_errors(tmp_path: Path) -> None:
    runner = CliRunner()

    empty_file = tmp_path / "empty.json"
    empty_file.write_text("{}", encoding="utf-8")

    res_ok = runner.invoke(main, ["scan", str(empty_file)])
    assert res_ok.exit_code == 0

    res_empty_fail = runner.invoke(main, ["scan", str(empty_file), "--fail-on-empty"])
    assert res_empty_fail.exit_code == 1

    # Parse error -> exit 2
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{broken", encoding="utf-8")
    res_parse = runner.invoke(main, ["scan", str(bad_json)])
    assert res_parse.exit_code == 2

    # Invalid trusted account ID -> exit 2
    res_bad_acct = runner.invoke(
        main, ["scan", str(FIXTURES / "clean.json"), "--trusted-account", "12345"]
    )
    assert res_bad_acct.exit_code == 2

    # Missing required PATH argument -> exit 2
    res_usage = runner.invoke(main, ["scan"])
    assert res_usage.exit_code == 2
