---
name: pciscript-guard
description: Clientless PCI DSS 4.0.1 (6.4.3 & 11.6.1) CSP report-to ingestor, checkout SRI SHA-384 verifier, HTTP security-header drift detector, and SHA-256 WORM QSA evidence vault with CLI and MCP 2026-07-28 stdio server.
---

# `pciscript-guard`

Zero-dependency clientless PCI DSS 4.0.1 (`6.4.3` & `11.6.1`) sentinel with a Pure Safe Rust (`#![forbid(unsafe_code)]`) persistent `--worker` IPC backend.

## CLI Usage

```bash
pciscript-guard scan-html --html-file checkout.html --registry registry.json
pciscript-guard ingest-csp-reports --reports-file csp_reports.json --registry registry.json
pciscript-guard diff-headers --baseline base.json --observed obs.json
pciscript-guard append-worm --db audit.db --event-type header_check --target-url https://shop.example/pay --payload-file event.json
pciscript-guard verify-worm --db audit.db
pciscript-guard export-qsa-bundle --merchant "Acme Store" --target-url https://shop.example/pay --db audit.db
pciscript-guard generate-csp-header --endpoint-url https://sentinel.example/csp-report
pciscript-guard verify-license
pciscript-guard benchmark --iterations 200
pciscript-guard mcp
```

## MCP Server (`2026-07-28` stdio JSON-RPC 2.0)

Start via `pciscript-guard-mcp` (4 MiB stdin frame guard). Exposed tools:
- `pci643_scan_html`
- `pci643_ingest_csp_reports`
- `pci643_diff_headers`
- `pci643_append_worm`
- `pci643_verify_worm`
- `pci643_export_qsa_bundle`
- `pci643_generate_csp_header`
