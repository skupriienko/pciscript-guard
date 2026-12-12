# Changelog

All notable changes to `pciscript-guard` are documented in this file.

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

### Changed
- Renamed package and repository from `pci-643-script-sentinel` (`pci_643_script_sentinel`) to `pciscript-guard` (`pciscript_guard`), including CLI entrypoints (`pciscript-guard`, `pciscript-guard-mcp`), `pyproject.toml` metadata, tests, and examples.
- Added `docs/spec.md` and refreshed `README.md` with pain-first framing, verified examples, architecture reference, and maintainer metadata.
- Patch-bumped Python package, Rust worker (`pci-643-worker`), CLI, and MCP server to `1.0.1`.

## [1.0.0] - 2026-12-07

### Added
- **Plane A (PCI DSS 6.4.3 / 11.6.1):** Clientless W3C `application/reports+json` (`report-to`) and legacy `application/csp-report` ingestor, deterministic SHA-256 fingerprint deduplicator, and HMAC-SHA256 signed Script Inventory & Business Justification Registry.
- **Plane B (PCI DSS 6.4.3):** Checkout HTML `<script>` extractor and SRI `sha384-<base64>` verifier (external & inline scripts, `crossorigin` checks, inline event handler / `eval` detector, 1:1 written justification verification).
- **Plane C (PCI DSS 11.6.1):** Payment-page HTTP security-header drift detector (`Content-Security-Policy`, `Reporting-Endpoints`, `Strict-Transport-Security`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`), SQLite WAL append-only SHA-256 hash-chained WORM audit vault with `BEFORE UPDATE`/`BEFORE DELETE` triggers, QSA / SAQ A-EP Evidence Bundle (JSON + Markdown), and Cloudflare/Nginx CSP header generator.
- **Safe Rust Worker (`pci-643-worker`):** Pure Safe Rust (`#![forbid(unsafe_code)]`) persistent `--worker` JSON-line stdio subprocess IPC backend with deterministic Python fallback.
- **CLI & MCP `2026-07-28`:** 10-subcommand CLI (`pciscript-guard`) and 7-tool stdio MCP server (`pciscript-guard-mcp`) with 4 MiB stdin frame guard.
- **Community Seed ($129/mo) License Guard:** Dual-contour `Apache-2.0` / Commercial Seed license verification.
