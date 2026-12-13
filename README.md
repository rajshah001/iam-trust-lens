# iam-trust-lens

[![CI](https://github.com/rajshah001/iam-trust-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/rajshah001/iam-trust-lens/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Offline Only](https://img.shields.io/badge/network-offline%20only-brightgreen.svg)](#offline-by-design)

Offline AWS IAM cross-account trust policy and privilege-escalation analyzer.

`iam-trust-lens` reads exported `aws iam get-account-authorization-details` JSON snapshots (one or more accounts) and optional static trust-policy JSON files, builds a directed trust and group-membership graph, and flags confused-deputy risks, broad federated trusts, stale external roles, privilege-escalation verbs, and composite external paths to admin — with **zero AWS API or network calls**.

---

## Offline by Design

- Pure Python 3.11+ standard library + `click`.
- Makes **no network or AWS SDK calls**; runs cleanly in air-gapped environments, CI pipelines, and security review sandboxes.
- URL-decodes inline and `AssumeRolePolicyDocument` policies automatically and resolves attached managed policies via `PolicyVersionList` (defaulting to the active default version).

---

## Installation

```bash
# Install from source with uv
uv venv .venv
uv pip install --python .venv/bin/python -e .

# Or with pip
pip install -e .

# Development dependencies (pytest, ruff)
pip install -e ".[dev]"
```

Verify installation:

```bash
iam-trust-lens --version
iam-trust-lens rules
```

---

## Quickstart

### 1. Export IAM authorization details (offline input)

Run once per AWS account using read-only IAM credentials:

```bash
aws iam get-account-authorization-details --output json > account-prod.json
```

Optional: export your AWS Organizations account list to suppress expected intra-org cross-account trust findings (`ITL0002`):

```bash
aws organizations list-accounts --output json > org-accounts.json
```

### 2. Scan one or multiple accounts

```bash
# Single account terminal table
iam-trust-lens scan account-prod.json --format table

# Multi-account cross-account trust graph with org allowlist
iam-trust-lens scan account-dev.json account-prod.json \
  --org-accounts-file org-accounts.json \
  --format html --out trust-report.html

# Static trust policy JSON file (e.g. from PR review)
iam-trust-lens scan ./trust-policy.json --trusted-account 111122223333

# SARIF 2.1.0 for GitHub Code Scanning
iam-trust-lens scan account-prod.json \
  --format sarif --out iam-trust-lens.sarif \
  --fail-on HIGH
```

---

## CLI Reference

```text
iam-trust-lens scan PATH... [OPTIONS]
```

| Option | Default | Description |
| --- | --- | --- |
| `PATH...` | *(required)* | One or more `get-account-authorization-details` JSON files, `get-role` JSON files, standalone trust-policy JSON files, or directories of `.json` files |
| `--trusted-account ID` | *(none)* | Trusted 12-digit AWS account ID (repeatable; exempt from `ITL0002`) |
| `--org-accounts-file FILE` | *(none)* | File listing trusted 12-digit account IDs (newline text with `#` comments, JSON array, or `aws organizations list-accounts` JSON) |
| `--unused-days N` | `90` | Flag externally trusted roles unused for more than `N` days (`ITL0007`) |
| `--format` | `table` | Report format: `table`, `json`, `sarif`, `md`, or `html` |
| `--out FILE` | stdout | Write rendered report to `FILE` |
| `--fail-on` | `HIGH` | Exit with code `1` when any finding is at or above `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `--fail-on-empty` | `false` | Exit with code `1` if zero IAM users, groups, and roles are parsed |

Other commands:

- `iam-trust-lens rules [--format table|json|md]` — list all built-in rules with severity, rationale, and remediation.
- `iam-trust-lens --version` — print installed version.

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | No findings at or above the `--fail-on` threshold |
| `1` | One or more findings at or above `--fail-on` (or `--fail-on-empty` triggered) |
| `2` | CLI usage error, invalid account ID, unreadable file, or JSON/schema parse error |

---

## Rules

| Rule | Severity | Title | Remediation |
| --- | --- | --- | --- |
| `ITL0001` | **HIGH** | Wildcard or account-root trust principal (`*` or `:root`) | Replace `*` or `:root` with explicit IAM role or user ARNs, and pair cross-account trusts with `aws:PrincipalOrgID` or `sts:ExternalId` conditions. |
| `ITL0002` | **HIGH** | Unguarded cross-account trust (confused-deputy risk) | Require an unguessable `sts:ExternalId` condition for third-party trusts, restrict internal org trusts with `aws:PrincipalOrgID` / `aws:SourceAccount`, or pass known org account IDs via `--trusted-account` / `--org-accounts-file`. |
| `ITL0003` | **MEDIUM** | Overly broad or unconditioned federated trust (SAML/OIDC) | Scope OIDC trusts with exact `StringEquals` conditions on both `:aud` and `:sub` (for example, an exact repo/branch or service account), and scope SAML trusts with exact `SAML:aud` (and `SAML:sub` where supported) without wildcards. |
| `ITL0004` | **MEDIUM** | Suspicious or non-AWS service principal domain | Verify the service principal name against official AWS documentation and ensure it ends with `.amazonaws.com` or `.amazon.com`. |
| `ITL0005` | **HIGH** | Unconditional privilege-escalation permission on `Resource: *` | Scope Resource ARNs to specific targets, attach a PermissionsBoundary, remove unnecessary IAM/PassRole permissions, or enforce restrictive Condition blocks (conditional statements are skipped and listed in the report). |
| `ITL0006` | **CRITICAL** | External trust path to privilege escalation | Immediately break the escalation path: tighten the role's trust policy (scope principals and enforce ExternalId/OrgID/exact OIDC sub) AND remove unconditional wildcard escalation verbs from the role and any roles it can assume. |
| `ITL0007` | **LOW** | Stale or never-used externally trusted role | Audit whether this external integration is still required. Decommission the role or remove its external trust statements if unused. |

### Escalation Verbs Tracked by `ITL0005`

- **Single-action verbs** (unconditional `Allow` with `Resource: *`):
  `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:PutRolePolicy`, `iam:PutUserPolicy`, `iam:AttachRolePolicy`, `iam:AttachUserPolicy`, `iam:AddUserToGroup`, `iam:UpdateAssumeRolePolicy`
- **Compound pairs** (unconditional `Allow` with `Resource: *`, across inline, managed, and inherited group policies):
  `iam:PassRole` combined with `lambda:CreateFunction`, `ec2:RunInstances`, or `ecs:RunTask`
- Statements matching these verbs that include a `Condition` block are skipped by `ITL0005` and explicitly listed in the report's **Conditional Escalation Verbs Skipped** section.

---

## Sample Output

Running against the included risky fixture:

```bash
iam-trust-lens scan tests/fixtures/authz/risky.json --format table
```

```text
iam-trust-lens v0.1.0 (offline IAM trust & escalation report)
==============================================================================
Files: 1 | Accounts: 1 | Users: 1 | Groups: 1 | Roles: 5
Graph: 12 nodes, 6 edges (3 cross-account/external)
Findings: 11 total (CRITICAL=2, HIGH=5, MEDIUM=2, LOW=2)
------------------------------------------------------------------------------
SEVERITY  RULE     RESOURCE                         SUMMARY
------------------------------------------------------------------------------
CRITICAL  ITL0006  BroadGitHubOIDCRole              Role 'BroadGitHubOIDCRole' is externally assumable
                                                    (ITL0003 via arn:aws:iam::111122223333:oidc-
                                                    provider/token.actions.githubusercontent.com) and
                                                    leads to privilege escalation (iam:PassRole +
                                                    lambda:CreateFunction).
  Resource ARN : arn:aws:iam::111122223333:role/BroadGitHubOIDCRole
  Principal    : arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com
  Remediation  : Immediately break the escalation path: tighten the role's
                 trust policy (scope principals and enforce
                 ExternalId/OrgID/exact OIDC sub) AND remove unconditional
                 wildcard escalation verbs from the role and any roles it can
                 assume.

CRITICAL  ITL0006  PublicWildcardAdmin              Role 'PublicWildcardAdmin' is externally assumable
                                                    (ITL0001 via *) and leads to privilege escalation
                                                    (iam:AttachRolePolicy).
  Resource ARN : arn:aws:iam::111122223333:role/PublicWildcardAdmin
  Principal    : *
  Remediation  : Immediately break the escalation path: tighten the role's
                 trust policy (scope principals and enforce
                 ExternalId/OrgID/exact OIDC sub) AND remove unconditional
                 wildcard escalation verbs from the role and any roles it can
                 assume.

HIGH      ITL0001  PublicWildcardAdmin              Role 'PublicWildcardAdmin' trust policy allows
                                                    wildcard Principal '*'.
  Resource ARN : arn:aws:iam::111122223333:role/PublicWildcardAdmin
  Principal    : *
  Remediation  : Replace '*' or ':root' with explicit IAM role or user ARNs,
                 and pair cross-account trusts with aws:PrincipalOrgID or
                 sts:ExternalId conditions.

HIGH      ITL0002  VendorCrossAccountRole           Role 'VendorCrossAccountRole' trusts untrusted
                                                    external account '999988887777' (principal
                                                    'arn:aws:iam::999988887777:role/VendorCollector')
                                                    without sts:ExternalId, aws:PrincipalOrgID, or
                                                    aws:SourceAccount.
  Resource ARN : arn:aws:iam::111122223333:role/VendorCrossAccountRole
  Principal    : arn:aws:iam::999988887777:role/VendorCollector
  Remediation  : Require an unguessable sts:ExternalId condition for third-
                 party trusts, restrict internal org trusts with
                 aws:PrincipalOrgID / aws:SourceAccount, or pass known
                 organization account IDs via --trusted-account / --org-
                 accounts-file.

HIGH      ITL0005  BroadGitHubOIDCRole              Role 'BroadGitHubOIDCRole' has unconditional Allow on
                                                    Resource '*' for escalation verb(s): iam:PassRole +
                                                    lambda:CreateFunction.
  Resource ARN : arn:aws:iam::111122223333:role/BroadGitHubOIDCRole
  Remediation  : Scope Resource ARNs to specific targets, attach a
                 PermissionsBoundary, remove unnecessary IAM/PassRole
                 permissions, or enforce restrictive Condition blocks (such as
                 iam:PassedToService or aws:ResourceTag).

HIGH      ITL0005  PublicWildcardAdmin              Role 'PublicWildcardAdmin' has unconditional Allow on
                                                    Resource '*' for escalation verb(s):
                                                    iam:AttachRolePolicy.
  Resource ARN : arn:aws:iam::111122223333:role/PublicWildcardAdmin
  Remediation  : Scope Resource ARNs to specific targets, attach a
                 PermissionsBoundary, remove unnecessary IAM/PassRole
                 permissions, or enforce restrictive Condition blocks (such as
                 iam:PassedToService or aws:ResourceTag).

HIGH      ITL0005  ci-admin                         User 'ci-admin' has unconditional Allow on Resource
                                                    '*' for escalation verb(s): iam:CreateAccessKey
                                                    (inherited via group(s): PlatformEscalators).
  Resource ARN : arn:aws:iam::111122223333:user/ci-admin
  Remediation  : Scope Resource ARNs to specific targets, attach a
                 PermissionsBoundary, remove unnecessary IAM/PassRole
                 permissions, or enforce restrictive Condition blocks (such as
                 iam:PassedToService or aws:ResourceTag).

MEDIUM    ITL0003  BroadGitHubOIDCRole              Role 'BroadGitHubOIDCRole' federated trust for
                                                    'arn:aws:iam::111122223333:oidc-
                                                    provider/token.actions.githubusercontent.com' is
                                                    overly broad: wildcard subject condition
                                                    (repo:acme/*).
  Resource ARN : arn:aws:iam::111122223333:role/BroadGitHubOIDCRole
  Principal    : arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com
  Remediation  : Scope OIDC trusts with exact StringEquals conditions on both
                 ':aud' and ':sub' (for example, an exact repo/branch or
                 service account), and scope SAML trusts with exact SAML:aud
                 (and SAML:sub where supported) without wildcards.

MEDIUM    ITL0004  TypoServiceRole                  Role 'TypoServiceRole' trusts service principal
                                                    'lambda.amazonaws.co' which does not end in
                                                    '.amazonaws.com' or '.amazon.com'.
  Resource ARN : arn:aws:iam::111122223333:role/TypoServiceRole
  Principal    : lambda.amazonaws.co
  Remediation  : Verify the service principal name against official AWS
                 documentation and ensure it ends with '.amazonaws.com' or
                 '.amazon.com'.

LOW       ITL0007  PublicWildcardAdmin              Role 'PublicWildcardAdmin' carries an external trust
                                                    (*) and has never been used (RoleLastUsed empty).
  Resource ARN : arn:aws:iam::111122223333:role/PublicWildcardAdmin
  Principal    : *
  Remediation  : Audit whether this external integration is still required.
                 Decommission the role or remove its external trust statements
                 if unused.

LOW       ITL0007  VendorCrossAccountRole           Role 'VendorCrossAccountRole' carries an external
                                                    trust (arn:aws:iam::999988887777:role/VendorCollector)
                                                    and was last used 697 days ago on 2025-01-15
                                                    (threshold: 90 days).
  Resource ARN : arn:aws:iam::999988887777:role/VendorCrossAccountRole
  Principal    : arn:aws:iam::999988887777:role/VendorCollector
  Remediation  : Audit whether this external integration is still required.
                 Decommission the role or remove its external trust statements
                 if unused.

------------------------------------------------------------------------------
Conditional Escalation Verbs Skipped (1 statement(s) skipped by ITL0005 because a Condition is present):
  - role/ConditionalBuilderRole | policy=ConditionalPolicyEdit (Sid=ScopedByTagCondition) | verbs=iam:PutRolePolicy | conditions=aws:ResourceTag/env
```

Running against the clean fixture:

```bash
iam-trust-lens scan tests/fixtures/authz/clean.json --fail-on LOW
```

```text
iam-trust-lens v0.1.0 (offline IAM trust & escalation report)
==============================================================================
Files: 1 | Accounts: 1 | Users: 1 | Groups: 1 | Roles: 2
Graph: 5 nodes, 3 edges (0 cross-account/external)
Findings: 0 total (CRITICAL=0, HIGH=0, MEDIUM=0, LOW=0)
------------------------------------------------------------------------------
No findings detected.
------------------------------------------------------------------------------
Conditional Escalation Verbs Skipped (1 statement(s) skipped by ITL0005 because a Condition is present):
  - role/InternalReleaseWorker | policy=ConditionalLambdaPassRole (Sid=PassRoleToLambdaOnly) | verbs=iam:PassRole, lambda:CreateFunction | conditions=iam:PassedToService
```

---

## Report Formats

- `table` — readable terminal summary, severity-sorted findings, and conditional skip notices.
- `json` — structured JSON containing summary metrics, findings, conditional skips, and the full trust graph (`nodes` and `edges`).
- `sarif` — SARIF 2.1.0 output ready for GitHub Code Scanning and security pipelines.
- `md` — GitHub-flavored Markdown tables for pull requests and audit reports.
- `html` — single self-contained offline HTML report with an inline SVG trust graph, full adjacency list, zero external CDN dependencies, and strict HTML escaping for all principal and resource names.

---

## Limitations

- **Point-in-time offline snapshots:** Results reflect only the exported JSON files provided. Dynamic runtime state (temporary STS session policies, active CloudTrail sessions) is not queried.
- **Organization guardrails not evaluated:** AWS Organizations Service Control Policies (SCPs), Resource Control Policies (RCPs), and IAM Permissions Boundaries are not evaluated; a reported escalation path may be blocked at runtime by an SCP or boundary.
- **Conditional escalation statements:** `ITL0005` intentionally skips statements that include a `Condition` block and lists them separately for manual verification rather than attempting symbolic condition evaluation.
- **Scope of resource policies:** Analysis focuses on IAM trust policies (`AssumeRolePolicyDocument`) and IAM identity policies (inline, attached managed, and group-inherited). Non-IAM resource policies (S3 buckets, KMS keys, SQS queues) are out of scope.
- **Stale role detection (`ITL0007`):** Relies on `RoleLastUsed` timestamps in `get-account-authorization-details` / `get-role` exports. Standalone static trust-policy JSON files lack usage metadata and are not evaluated for `ITL0007`.

---

## License

[MIT](LICENSE)
