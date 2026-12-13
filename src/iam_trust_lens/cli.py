"""Command-line interface for iam-trust-lens."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from iam_trust_lens import __version__
from iam_trust_lens.loader import LoadError, load_org_accounts_file, load_paths
from iam_trust_lens.model import Severity, is_valid_account_id
from iam_trust_lens.report import SUPPORTED_FORMATS, render_report
from iam_trust_lens.report.json_report import render_rules_json
from iam_trust_lens.report.text import render_rules_markdown, render_rules_table
from iam_trust_lens.rules import analyze, list_rules


def _validate_trusted_accounts(
    _ctx: click.Context, _param: click.Parameter, values: tuple[str, ...]
) -> tuple[str, ...]:
    cleaned: list[str] = []
    for raw in values:
        acct = raw.strip()
        if not is_valid_account_id(acct):
            raise click.BadParameter(f"'{raw}' is not a valid 12-digit AWS account ID.")
        cleaned.append(acct)
    return tuple(cleaned)


def _validate_non_negative_int(_ctx: click.Context, _param: click.Parameter, value: int) -> int:
    if value < 0:
        raise click.BadParameter("must be 0 or greater.")
    return value


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="iam-trust-lens")
def main() -> None:
    """Offline AWS IAM cross-account trust policy and privilege-escalation analyzer.

    Reads exported `aws iam get-account-authorization-details` JSON dumps and/or
    static trust-policy JSON files with zero AWS API or network calls.
    """


@main.command("scan")
@click.argument("paths", nargs=-1, required=True, metavar="PATH...")
@click.option(
    "--trusted-account",
    "trusted_accounts",
    multiple=True,
    metavar="ID",
    callback=_validate_trusted_accounts,
    help="Trusted 12-digit AWS account ID (repeatable; exempt from ITL0002).",
)
@click.option(
    "--org-accounts-file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    metavar="FILE",
    help="File listing trusted org account IDs (newline text or AWS Organizations JSON).",
)
@click.option(
    "--unused-days",
    type=int,
    default=90,
    show_default=True,
    callback=_validate_non_negative_int,
    metavar="N",
    help="Flag externally trusted roles unused for more than N days (ITL0007).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(SUPPORTED_FORMATS, case_sensitive=False),
    default="table",
    show_default=True,
    help="Report output format.",
)
@click.option(
    "--out",
    "out_file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    metavar="FILE",
    help="Write report to FILE instead of stdout.",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"], case_sensitive=False),
    default="HIGH",
    show_default=True,
    help="Exit with code 1 when any finding is at or above this severity threshold.",
)
@click.option(
    "--fail-on-empty",
    is_flag=True,
    default=False,
    help="Exit with code 1 if zero IAM users, groups, and roles are parsed from inputs.",
)
def scan_cmd(
    paths: tuple[str, ...],
    trusted_accounts: tuple[str, ...],
    org_accounts_file: Path | None,
    unused_days: int,
    output_format: str,
    out_file: Path | None,
    fail_on: str,
    fail_on_empty: bool,
) -> None:
    """Scan IAM authorization-details dumps and static trust policies offline.

    Exit codes:
      0  No findings at or above --fail-on threshold
      1  Findings at or above --fail-on threshold (or --fail-on-empty triggered)
      2  Usage or parse error
    """
    trusted_set: set[str] = set(trusted_accounts)
    if org_accounts_file is not None:
        try:
            trusted_set.update(load_org_accounts_file(org_accounts_file))
        except LoadError as exc:
            click.echo(f"Error: {exc}", err=True)
            sys.exit(2)

    try:
        dataset = load_paths(paths)
    except LoadError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(2)

    if fail_on_empty and dataset.entity_count == 0:
        click.echo(
            "Error: no IAM users, groups, or roles were found in the supplied inputs "
            "(--fail-on-empty).",
            err=True,
        )
        sys.exit(1)

    result = analyze(
        dataset,
        trusted_accounts=trusted_set,
        unused_days=unused_days,
    )
    rendered = render_report(result, output_format)

    if out_file is not None:
        try:
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            click.echo(f"Error: unable to write output file '{out_file}': {exc}", err=True)
            sys.exit(2)
    else:
        click.echo(rendered, nl=False)

    threshold = Severity.from_str(fail_on)
    if result.has_findings_at_or_above(threshold):
        sys.exit(1)
    sys.exit(0)


@main.command("rules")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["table", "json", "md"], case_sensitive=False),
    default="table",
    show_default=True,
    help="Output format for rule catalog.",
)
def rules_cmd(output_format: str) -> None:
    """List all built-in trust and privilege-escalation rules."""
    rules = list_rules()
    fmt = output_format.lower()
    if fmt == "json":
        click.echo(render_rules_json(rules), nl=False)
    elif fmt == "md":
        click.echo(render_rules_markdown(rules), nl=False)
    else:
        click.echo(render_rules_table(rules), nl=False)


if __name__ == "__main__":
    main()
