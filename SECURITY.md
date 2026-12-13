# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories on
`rajshah001/iam-trust-lens` rather than opening a public issue.

Include:
- A description of the vulnerability and its impact
- Minimal reproduction steps or a sanitized sample IAM export JSON
- Affected version and Python runtime

We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan promptly.

## Security Design Notes

- `iam-trust-lens` operates **strictly offline** and makes no AWS API or network calls.
- All untrusted inputs (principal names, ARNs, policy names, filenames) are HTML-escaped in HTML reports and serialized safely in JSON/SARIF reports.
- Do not commit production `get-account-authorization-details` exports containing real account IDs or internal role naming to public repositories.
