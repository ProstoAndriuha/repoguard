# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Security Design

- `repoguard` runs 100% locally with zero telemetry and zero outbound network requests during scanning.
- The official GitHub Action (`action.yml`) downloads prebuilt release binaries and verifies their SHA-256 checksum against `SHA256SUMS.txt` before execution.
- All GitHub Action inputs are passed via `env:` rather than direct shell interpolation.
- Detected credentials (`SEC001`) are automatically redacted in console, PR annotation, JSON, and SARIF output.

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/ProstoAndriuha/repoguard/security/advisories/new). We aim to acknowledge reports within 48 hours.
