# `pci-643-script-sentinel`

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe #![forbid(unsafe_code)]](https://img.shields.io/badge/rust-forbid(unsafe__code)-orange.svg)](rust/src/lib.rs)
[![PCI DSS 4.0.1](https://img.shields.io/badge/PCI%20DSS-4.0.1%20(6.4.3%20%26%2011.6.1)-brightgreen.svg)](docs/ARCHITECTURE_AND_RATIONALE.md)
[![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-purple.svg)](src/pci_643_script_sentinel/mcp_server.py)

**Clientless PCI DSS 4.0.1 (`6.4.3` & `11.6.1`) Script Inventory, W3C `CSP report-to` Ingestor, Checkout `SRI SHA-384` Verifier, HTTP Security-Header Drift Detector, and SHA-256 WORM QSA Evidence Vault.**

Zero runtime Python dependencies. Zero client-side JavaScript agents injected into your checkout page. Backed by a Pure Safe Rust (`#![forbid(unsafe_code)]`) persistent `--worker` IPC binary with deterministic Python fallback.

---

## Why Clientless?

Most PCI DSS 6.4.3 / 11.6.1 vendors inject their own heavyweight third-party JavaScript monitor into your payment page—expanding your checkout attack surface and costing **$500–$2,000+/month**.

`pci-643-script-sentinel` delegates runtime telemetry to the browser's native, zero-byte sensor (`Content-Security-Policy` + `Reporting-Endpoints` / `report-to`) and pairs it with deterministic server-side `SRI SHA-384` verification, HTTP security-header drift detection, and an append-only SHA-256 WORM audit vault.

---

## Three-Plane Architecture

| Plane | PCI DSS 4.0.1 | Capabilities |
| :--- | :--- | :--- |
| **Plane A** | `6.4.3` / `11.6.1` | W3C `application/reports+json` (`report-to`) & `application/csp-report` ingestor, deterministic SHA-256 fingerprint deduplicator, HMAC-SHA256 signed Script Inventory & Business Justification Registry. |
| **Plane B** | `6.4.3` | Checkout HTML `<script>` extractor, `sha384-<base64>` SRI verifier, `crossorigin` check, inline event (`onclick`/`onload`) & dynamic execution (`eval`/`new Function`) detector, 1:1 written justification check. |
| **Plane C** | `11.6.1` | Payment-page HTTP security-header drift detector (`Content-Security-Policy`, `Reporting-Endpoints`, `Strict-Transport-Security`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`), SQLite WAL SHA-256 hash-chained WORM vault, QSA / SAQ A-EP Evidence Bundle (JSON + Markdown), Cloudflare/Nginx CSP header generator. |

---

## Quickstart

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
```

### Python API

```python
from pci_643_script_sentinel import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    WormAuditVault,
    diff_security_headers,
    export_qsa_evidence_bundle,
    ingest_csp_reports,
    scan_checkout_html,
)

registry = ScriptInventoryRegistry(
    entries=[
        AuthorizedScriptEntry(
            script_id="stripe-v3",
            src_pattern="https://js.stripe.com/v3/*",
            business_justification="Primary tokenized card payment processor (SAQ A-EP).",
            owner="payments-platform",
            approved_at="2026-12-07T00:00:00Z",
        )
    ]
)

html = '<script src="https://js.stripe.com/v3/stripe.js" integrity="sha384-..." crossorigin="anonymous"></script>'
scan = scan_checkout_html(html, target_url="https://shop.example/checkout", registry=registry)
print("PCI 6.4.3 Compliant:", scan.pci_643_compliant)
```

### CLI & MCP `2026-07-28`

```bash
pci-643-script-sentinel scan-html --html-file checkout.html --registry registry.json
pci-643-script-sentinel ingest-csp-reports --reports-file reports.json --registry registry.json
pci-643-script-sentinel diff-headers --baseline base.json --observed obs.json
pci-643-script-sentinel verify-worm --db audit.db
pci-643-script-sentinel export-qsa-bundle --merchant "Acme" --target-url https://shop.example/pay --db audit.db
pci-643-script-sentinel generate-csp-header --endpoint-url https://sentinel.example/csp-report
pci-643-script-sentinel benchmark --iterations 500
pci-643-script-sentinel-mcp
```

---

## When NOT to Use

Do **not** use `pci-643-script-sentinel` as a standalone solution if:
1. You require **active runtime DOM mutation blocking** inside the browser beyond what native `Content-Security-Policy` + `Subresource Integrity (SRI)` already enforces.
2. Your payment page does **not** use `Content-Security-Policy` / `Reporting-Endpoints` and you cannot configure response headers at your CDN, reverse proxy, or origin server.
3. You need a **hosted multi-tenant SaaS dashboard** out of the box—this package is the deterministic core engine, CLI, and MCP server designed to run in CI/CD, edge workers, or self-hosted compliance pipelines.

---

## Documentation & Examples

- [Architecture & Rationale](docs/ARCHITECTURE_AND_RATIONALE.md)
- [Usage & Examples](docs/USAGE_AND_EXAMPLES.md)
- [Quickstart Example](examples/01_quickstart.py)
- [Real-World Pipeline Example](examples/02_real_world_pipeline.py)
- [Edge Cases & Benchmark](examples/03_edge_cases_and_benchmark.py)

---

## Licensing

- **Open-Source Core (`Apache-2.0`):** Free for evaluation, internal non-commercial auditing, and open-source use ([LICENSE](LICENSE)).
- **Commercial Seed (`$129/mo`):** Required for commercial multi-merchant SaaS or managed QSA/MSP delivery ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).
