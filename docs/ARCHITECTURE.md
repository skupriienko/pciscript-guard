# pciscript-guard — Architecture

## Overview

`pciscript-guard` is a deterministic, local-first validation and compliance gate targeting **PCI DSS v4.0.1 Client-Side Script Integrity**. It runs without external network daemons or SaaS lock-in, exposing reproducible CLI exit codes and machine-readable JSON reports for CI/CD pipelines and AI agent workflows.

## Design Goals

1. **Deterministic Verification:** Identical inputs always yield identical findings, severity classifications, and exit codes across developer laptops and CI runners.
2. **Zero-Daemon Execution:** Runs in-process or via a lightweight CLI without requiring PostgreSQL, Redis, or cloud API keys.
3. **Fail-Closed Compliance Gates:** Missing required fields, malformed structures, or policy violations produce explicit non-zero exit codes rather than silent warnings.
4. **Reader-First Diagnostics:** Every finding includes a concise rule identifier, location pointer, remediation hint, and structured JSON serialization.
5. **Strict Boundary Isolation:** Input parsing avoids shell execution (`shell=False`), bounds payload sizes, and separates pure validation logic from CLI I/O.

## System Topology (ASCII Diagram)

```text
+-----------------------------------------------------------------------+
|                       Input Artifacts / Payloads                      |
|         (XML / JSON / CSV / GeoJSON / Archives / CLI Arguments)       |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                 Layer 1: Ingestion & Boundary Guards                  |
|   - Size / depth / encoding checks (UTF-8, strict parse limits)       |
|   - Schema sniffing & canonical normalization                         |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|               Layer 2: Deterministic Rule Evaluation                  |
|   - Domain contract rules for PCI DSS v4.0.1 Client-Side Script Inte |
|   - Cross-field invariants, totals, & regulatory policy checks        |
|   - Zero external network calls during offline validation             |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                Layer 3: Findings, Receipts & Reporting                |
|   - Structured Finding[] records (rule_id, severity, path, message)   |
|   - Optional SHA-256 integrity digest for audit provenance            |
|   - CLI exit code (0 = PASS, non-zero = FAIL / POLICY VIOLATION)      |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                 Layer 4: Consumers (CI / Humans / MCP)                |
|   - GitHub Actions / GitLab CI / pre-commit gates                     |
|   - Developer terminal output & JSON downstream automation            |
+-----------------------------------------------------------------------+
```

## Module Responsibilities

| Layer | Responsibility | Invariants |
| :--- | :--- | :--- |
| **Ingestion** | Load and normalize input files safely | Strict UTF-8 / size bounds; no unsafe deserialization |
| **Validator Core** | Evaluate domain & structural rules | Pure functions; deterministic ordering of findings |
| **Reporter** | Emit human-readable text or JSON | Valid JSON schema on `--json`; predictable exit codes |
| **CLI / Integration** | Argument parsing & exit-code mapping | Zero side effects when run in check/audit mode |

## Failure Modes & Effects Analysis (AIAG-VDA FMEA)

| ID | Failure Mode | Potential Effect | Severity (1-10) | Mitigation |
| :--- | :--- | :--- | :---: | :--- |
| **FM-01** | Malformed or truncated input payload | Crash or false pass | 9 | Strict parser with explicit error finding & non-zero exit |
| **FM-02** | Silent schema/standard version drift | Non-compliant submission rejected downstream | 8 | Explicit version/namespace validation pinned to `PCI DSS v4.0.1 Client-Side Script Integrity` |
| **FM-03** | Oversized input or nested entity expansion | Memory exhaustion / CI timeout | 8 | Bounded file size checks and safe parser defaults |
| **FM-04** | Non-deterministic finding order | Flaky CI snapshots and noisy diffs | 5 | Canonical sorting by `(rule_id, path, message)` |
| **FM-05** | Missing or empty mandatory field | Regulatory/partner rejection | 9 | Fail-closed required-field assertions |
| **FM-06** | Unintended secret or PII echo in logs | Credential/data leak (`CWE-200`) | 9 | Redact sensitive values in diagnostic output |

## Security & Operational Posture

- **Offline-First:** No telemetry, phone-home requests, or hidden cloud calls.
- **Reproducible CI:** Designed to run identically under `pytest`, `pre-commit`, and containerized CI runners.
- **Primary Standard Reference:** PCI DSS v4.0.1 Client-Side Script Integrity — <https://www.pcisecuritystandards.org/>

## Related Documentation

- [README.md](../README.md) — Quickstart, CLI usage, and license information
- [COMPETITIVE_RESEARCH.md](COMPETITIVE_RESEARCH.md) — Ecosystem positioning, cited findings, and competitor matrix
