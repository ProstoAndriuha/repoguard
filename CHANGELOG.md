# Changelog

All notable changes to `repoguard` will be documented in this file.

## [0.1.0] - 2026-12-13

### Added
- Modular rule engine where every rule lives in its own file under `src/rules/`.
- Supply-chain rules: `GHA001` (unpinned GitHub Actions), `GHA002` (missing / `write-all` workflow permissions), `GHA003` (GitHub Actions script injection).
- Security & hygiene rules: `SEC001` (secret leak detector with redaction), `HYG001` (AI-slop markers), `HYG002` (LICENSE validation), `HYG003` (`SECURITY.md` check), `HYG004` (large binary/file guard).
- Output formatters: `pretty`, `github` (PR inline annotations), `sarif` (SARIF 2.1.0 for GitHub Code Scanning), and `json`.
- PR diff scanning (`repoguard check --diff <base-ref>`) and `repoguard.toml` configuration.
- Composite GitHub Action (`action.yml`) that downloads prebuilt release binaries with SHA-256 verification.
