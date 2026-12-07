# Architecture & Rationale (`pci-643-script-sentinel`)

## 1. Problem Statement (PCI DSS 4.0.1 `6.4.3` & `11.6.1`)

Under PCI DSS 4.0.1 (mandatory March 31, 2025):
- **Requirement 6.4.3:** Every payment-page script loaded and executed in the consumer's browser must be authorized, have a documented 1:1 business/technical justification, and have its integrity assured (e.g., via Subresource Integrity `sha384` or CSP).
- **Requirement 11.6.1:** A change- and tamper-detection mechanism must alert personnel to unauthorized modifications to HTTP headers and the contents of payment pages as received by the consumer browser.

## 2. Clientless Three-Plane Design

```text
Browser (0 bytes of vendor JS)
  ├── native CSP + Reporting-Endpoints ──▶ Plane A: W3C report-to Ingestor & Deduplicator
  ├── checkout HTML <script> + SRI     ──▶ Plane B: Deterministic SHA-384 & Justification Scanner
  └── payment-page HTTP headers        ──▶ Plane C: 11.6.1 Header Drift + SQLite WAL WORM Vault
                                                └──▶ QSA / SAQ A-EP Evidence Bundle (JSON + MD)
```

## 3. Pure Safe Rust Worker (`RB-ENG-11`)

`rust/src/{lib.rs,main.rs}` enforces `#![forbid(unsafe_code)]` and compiles to `pci-643-worker` with zero external crates. Python communicates over persistent `--worker` JSON-line stdio subprocess IPC (`src/pci_643_script_sentinel/rust_core/worker.py`) and automatically falls back to `fallback.py` if the compiled binary is absent.
