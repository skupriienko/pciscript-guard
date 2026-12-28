# `pciscript-guard`

![Version](https://img.shields.io/badge/version-1.0.1-blue)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe #![forbid(unsafe_code)]](https://img.shields.io/badge/rust-forbid(unsafe__code)-orange.svg)](rust/src/lib.rs)
[![PCI DSS 4.0.1](https://img.shields.io/badge/PCI%20DSS-4.0.1%20(6.4.3%20%26%2011.6.1)-brightgreen.svg)](docs/spec.md)
[![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-purple.svg)](src/pciscript_guard/mcp_server.py)

**Stop paying $500–$2,000/month for third-party checkout JS agents.** `pciscript-guard` delivers clientless PCI DSS 4.0.1 (`6.4.3` & `11.6.1`) compliance using native browser telemetry (`CSP report-to`), deterministic `SRI SHA-384` verification, HTTP security-header drift detection, and a SHA-256 WORM QSA evidence vault.

---

## The Problem

See details below.
## Pain-First Overview

Every third-party script monitor you inject into your checkout page *increases* your Magecart attack surface while charging $6,000–$24,000/year per domain. Yet PCI DSS 4.0.1 (`6.4.3` and `11.6.1`) only requires that:
1. Every payment-page script is authorized, justified 1:1, and integrity-checked.
2. Any unauthorized script or HTTP security-header change is detected and logged in tamper-evident evidence.

`pciscript-guard` delegates runtime telemetry to the browser's zero-byte native sensor (`Content-Security-Policy` + `Reporting-Endpoints`), pairs it with deterministic server-side `SRI SHA-384` scanning and header drift checks, and stores QSA-ready evidence in an append-only SQLite SHA-256 WORM vault—with zero runtime Python dependencies and a Pure Safe Rust (`#![forbid(unsafe_code)]`) `--worker` backend.

---

## Quickstart

See details below.

## Verified Examples

See details below.

### Quickstart Installation

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
```

### Python API (`examples/01_quickstart.py`)

```python
from pciscript_guard import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    get_worker_client,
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

client = get_worker_client()
script_body = b"window.Stripe = function(){};"
sri_hash = client.sha384_sri(script_body)

html = f'<script src="https://js.stripe.com/v3/stripe.js" integrity="{sri_hash}" crossorigin="anonymous"></script>'
scan = scan_checkout_html(
    html,
    target_url="https://shop.example/checkout",
    registry=registry,
    external_scripts={"https://js.stripe.com/v3/stripe.js": script_body},
)
print("PCI 6.4.3 compliant:", scan.pci_643_compliant)
```

### CLI & MCP `2026-07-28`

```bash
pciscript-guard scan-html --html-file checkout.html --registry registry.json
pciscript-guard ingest-csp-reports --reports-file reports.json --registry registry.json
pciscript-guard diff-headers --baseline base.json --observed obs.json
pciscript-guard verify-worm --db audit.db
pciscript-guard export-qsa-bundle --merchant "Acme" --target-url https://shop.example/pay --db audit.db
pciscript-guard generate-csp-header --endpoint-url https://sentinel.example/csp-report
pciscript-guard benchmark --iterations 500
pciscript-guard-mcp
```

Run the verified example scripts:

```bash
python examples/01_quickstart.py
python examples/02_real_world_pipeline.py
python examples/03_edge_cases_and_benchmark.py
```

---

## Technical Architecture & Specialist Reference

| Plane | PCI DSS 4.0.1 | Module | Capabilities |
| :--- | :--- | :--- | :--- |
| **Plane A** | `6.4.3` / `11.6.1` | `plane_a_csp.py` | W3C `application/reports+json` (`report-to`) & `application/csp-report` ingestor, SHA-256 fingerprint deduplicator, HMAC-SHA256 signed Script Inventory & Justification Registry. |
| **Plane B** | `6.4.3` | `plane_b_sri.py` | Checkout HTML `<script>` extractor, `sha384-<base64>` SRI verifier, `crossorigin` check, inline event (`onclick`/`onload`) & dynamic execution (`eval`/`new Function`) detector, 1:1 justification check. |
| **Plane C** | `11.6.1` | `plane_c_worm.py` | Monitored security-header drift detector (`CSP`, `Reporting-Endpoints`, `HSTS`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`), SQLite WAL SHA-256 hash-chained WORM vault (`BEFORE UPDATE`/`DELETE` triggers), QSA / SAQ A-EP Evidence Bundle (JSON + MD). |
| **Rust IPC** | Core | `rust/src/lib.rs` | Pure Safe Rust (`#![forbid(unsafe_code)]`, zero external crates) `pci-643-worker --worker` JSON-line stdio IPC with automatic Python fallback (`rust_core/fallback.py`). |

- [Specification](docs/spec.md)
- [Architecture & Rationale](docs/ARCHITECTURE_AND_RATIONALE.md)
- [Usage & Examples](docs/USAGE_AND_EXAMPLES.md)

---

## Competitive Comparison Matrix

| Dimension | `pciscript-guard` | Enterprise Suite / SaaS | Ad-Hoc Scripts |
| :--- | :--- | :--- | :--- |
| **Deployment** | Zero-daemon local CLI / Python library | Heavy cloud service / vendor lock-in | Unmaintained glue scripts |
| **Standard Coverage** | Deterministic PCI DSS v4.0.1 Client-Side Script Integrity checks | Broad suite with slow onboarding | Partial regex checks |
| **CI/CD Exit Codes** | Deterministic pass/fail JSON & exit codes | Webhook/dashboard oriented | Inconsistent stderr output |
| **Cost & License** | Open-core / local execution | Per-seat or per-volume SaaS fee | High maintenance cost |
| **5. Onboarding** | Minutes (local install) | Weeks–months | Hours–days |

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details and verified citations.

## When NOT to Use

Do **not** use `pciscript-guard` as a standalone solution if:
1. You require **active runtime DOM mutation blocking** inside the browser beyond what native `Content-Security-Policy` + `Subresource Integrity (SRI)` already enforces.
2. Your payment page does **not** use `Content-Security-Policy` / `Reporting-Endpoints` and you cannot configure response headers at your CDN, reverse proxy, or origin server.
3. You need a **hosted multi-tenant SaaS dashboard** out of the box—this package is the deterministic core engine, CLI, and MCP server designed for CI/CD, edge workers, or self-hosted compliance pipelines.

---

## Licensing

- **Open-Source Core (`Apache-2.0`):** Free for evaluation, internal non-commercial auditing, and open-source use ([LICENSE](LICENSE)).
- **Commercial Seed (`$129/mo`):** Required for commercial multi-merchant SaaS or managed QSA/MSP delivery ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

---

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/
