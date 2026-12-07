---
name: pci-643-script-sentinel
description: Clientless PCI DSS 4.0.1 (6.4.3 & 11.6.1) CSP report-to ingestor, checkout SRI SHA-384 verifier, HTTP security-header drift detector, and SHA-256 WORM QSA evidence vault with CLI and MCP 2026-07-28 stdio server.
---

# `pci-643-script-sentinel`

Zero-dependency clientless PCI DSS 4.0.1 (`6.4.3` & `11.6.1`) sentinel with a Pure Safe Rust (`#![forbid(unsafe_code)]`) persistent `--worker` IPC backend.

## CLI Usage

```bash
pci-643-script-sentinel scan-html --html-file checkout.html --registry registry.json
pci-643-script-sentinel ingest-csp-reports --reports-file csp_reports.json --registry registry.json
pci-643-script-sentinel diff-headers --baseline base.json --observed obs.json
pci-643-script-sentinel append-worm --db audit.db --event-type header_check --target-url https://shop.example/pay --payload-file event.json
pci-643-script-sentinel verify-worm --db audit.db
pci-643-script-sentinel export-qsa-bundle --merchant "Acme Store" --target-url https://shop.example/pay --db audit.db
pci-643-script-sentinel generate-csp-header --endpoint-url https://sentinel.example/csp-report
pci-643-script-sentinel verify-license
pci-643-script-sentinel benchmark --iterations 200
pci-643-script-sentinel mcp
```

## MCP Server (`2026-07-28` stdio JSON-RPC 2.0)

Start via `pci-643-script-sentinel-mcp` (4 MiB stdin frame guard). Exposed tools:
- `pci643_scan_html`
- `pci643_ingest_csp_reports`
- `pci643_diff_headers`
- `pci643_append_worm`
- `pci643_verify_worm`
- `pci643_export_qsa_bundle`
- `pci643_generate_csp_header`
