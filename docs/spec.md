# `pciscript-guard` Specification

## 1. Scope & Standards

`pciscript-guard` implements deterministic verification and audit-evidence tooling for **PCI DSS 4.0.1**:
- **Requirement 6.4.3:** Every script loaded and executed on a payment page must be authorized, have a documented 1:1 business/technical justification, and have its integrity assured (Subresource Integrity `sha384-<base64>` and/or Content Security Policy).
- **Requirement 11.6.1:** Unauthorized modifications to HTTP security headers and payment-page script contents must be detected and recorded in a tamper-evident audit log.

## 2. Functional Planes

### Plane A (`plane_a_csp.py`): Clientless Telemetry & Script Registry
- Ingests W3C `application/reports+json` (`report-to` / `Reporting-Endpoints`) and legacy `application/csp-report` payloads.
- Deduplicates violations using deterministic SHA-256 fingerprints (`blocked-uri`, `violated-directive`, `document-uri`, `source-file`).
- Validates scripts against `ScriptInventoryRegistry` (1:1 `AuthorizedScriptEntry` with `script_id`, `src_pattern`, `business_justification`, `owner`, `approved_at`, optional HMAC-SHA256 signature).

### Plane B (`plane_b_sri.py`): Checkout HTML & SRI SHA-384 Scanner
- Extracts `<script>` elements (external `src` and inline bodies) from checkout HTML.
- Verifies `integrity="sha384-<base64>"` and `crossorigin` attributes against expected script content hashes.
- Flags unauthorized scripts, missing 1:1 justifications, inline event handlers (`onclick`, `onload`, etc.), and dynamic execution (`eval`, `new Function`).

### Plane C (`plane_c_worm.py`): Header Drift & SQLite WORM Vault
- Diffs observed payment-page HTTP headers against baseline across monitored headers: `Content-Security-Policy`, `Reporting-Endpoints`, `Strict-Transport-Security`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`.
- Appends events into a SQLite WAL-mode WORM vault (`WormAuditVault`) protected by SHA-256 hash chaining (`GENESIS_HASH` root) and SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers.
- Exports QSA / SAQ A-EP Evidence Bundles (JSON + Markdown) and generates Cloudflare/Nginx CSP + `Reporting-Endpoints` header snippets.

## 3. Pure Safe Rust Worker IPC (`rust/src/{lib.rs,main.rs}`)
- Compiled binary `pci-643-worker` enforces `#![forbid(unsafe_code)]` with zero external crates.
- Communicates with Python (`rust_core/worker.py`) over persistent `--worker` JSON-line stdio IPC (`sha256`, `sha384_sri`, `csp_fingerprint`, `extract_scripts`, `ping`).
- Automatically falls back to pure-Python `rust_core/fallback.py` when the compiled binary is not present.

## 4. CLI & MCP `2026-07-28`
- **CLI (`pciscript-guard`):** `scan-html`, `ingest-csp-reports`, `diff-headers`, `append-worm`, `verify-worm`, `export-qsa-bundle`, `generate-csp-header`, `verify-license`, `benchmark`, `mcp`.
- **MCP (`pciscript-guard-mcp`):** Stdio JSON-RPC 2.0 server with a `4 MiB` stdin frame guard.
