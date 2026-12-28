# `pciscript-guard` Architecture (`v1.0.1`)

`pciscript-guard` delivers **clientless PCI DSS v4.0.1 (`6.4.3` and `11.6.1`) compliance** without injecting third-party JavaScript agents into checkout pages. It delegates runtime telemetry to the browser's native zero-byte sensors (`Content-Security-Policy` + `Reporting-Endpoints`), pairs them with deterministic server-side `SRI SHA-384` scanning and HTTP security-header drift detection, and persists tamper-evident QSA evidence inside an append-only SQLite SHA-256 WORM vault—backed by zero runtime Python dependencies and a Pure Safe Rust (`#![forbid(unsafe_code)]`) `--worker` binary.

## 1. Clientless Dual-Plane Compliance Pipeline

```text
  Checkout HTML + HTTP Response Headers (CSP, Reporting-Endpoints, HSTS)
        |
        v  1. scan_checkout_html() + Header Drift Detector
  +-------------------------------------------------------------------+
  |  AuthorizedScriptEntry / ScriptInventoryRegistry                  |
  |  - Verify every script is authorized & justified 1:1 (Req 6.4.3)  |
  |  - Verify SRI SHA-384 integrity hash matches pinned artifact      |
  |  - Detect HTTP security-header modifications (Req 11.6.1)         |
  +-------------------------------------------------------------------+
        |
        v  2. Worker Backend (Pure Safe Rust --worker OR Python stdlib)
  SHA-384 Digest Verification + Canonical Evidence Serialization
        |
        v  3. Append-Only SQLite SHA-256 WORM Vault
  Tamper-Evident QSA Evidence Log (immutable audit history)
        |
        v  4. Output Surfaces
  Python API  |  CLI  |  pciscript-guard MCP Server (MCP 2026-07-28)
```

## 2. Core Components & Real API Surface

| Surface | Symbol / File | Responsibility | Invariant |
| :--- | :--- | :--- | :--- |
| **Inventory Entry** | `pciscript_guard.AuthorizedScriptEntry` | Captures `script_id`, `src_pattern`, `business_justification`, `owner`, `approved_at` | 1:1 justification per Req 6.4.3 |
| **Registry** | `pciscript_guard.ScriptInventoryRegistry` | Holds approved checkout script entries | Fail-closed on unknown scripts |
| **HTML Scanner** | `pciscript_guard.scan_checkout_html()` | Audits checkout HTML against `ScriptInventoryRegistry` | Flags unauthorized / unhashed scripts |
| **Worker Client** | `pciscript_guard.get_worker_client()` | Dispatches SHA-384 / hashing to Pure Safe Rust `--worker` | Bit-identical Python fallback |
| **Rust Core** | `rust/src/lib.rs` | `#![forbid(unsafe_code)]` safe Rust implementation | Zero `unsafe`, zero FFI |
| **MCP Server** | `src/pciscript_guard/mcp_server.py` | `MCP 2026-07-28` `stdio` JSON-RPC 2.0 server | Strictly local transport |

## 3. PCI DSS v4.0.1 Control Mapping (`6.4.3` & `11.6.1`)

- **Requirement 6.4.3 (Authorization, Integrity, Inventory & Justification):** Enforced deterministically via `ScriptInventoryRegistry` (`AuthorizedScriptEntry` fields) and server-side `SRI SHA-384` verification.
- **Requirement 11.6.1 (Change & Tamper Detection):** Enforced via HTTP security-header drift detection (especially `Content-Security-Policy` and `Reporting-Endpoints`) plus periodic scanning recorded inside the SQLite SHA-256 WORM vault.
- **Zero-Byte Native Browser Sensor:** Replacing injected third-party JS monitoring agents with native `CSP report-to` eliminates the paradox of expanding your Magecart attack surface just to monitor it.

## 4. AIAG-VDA FMEA Controls

| Failure Mode | Potential Effect | Severity | Detection / Control | Mitigation |
| :--- | :--- | :-: | :--- | :--- |
| Unauthorized script injected on checkout | Magecart card skimming | Critical | `scan_checkout_html()` vs `ScriptInventoryRegistry` | Fail CI / alert immediately |
| Missing `business_justification` | Failed QSA audit (Req 6.4.3) | High | Required `AuthorizedScriptEntry` field | Block unregistered entries |
| Tampered CDN script / bad `SRI SHA-384` | Silent malicious JS execution | Critical | `SRI SHA-384` digest mismatch check | Browser refuses execution |
| Dropped/weakened CSP header | Unblocked exfiltration (Req 11.6.1) | Critical | HTTP security-header drift check | Alert & record in WORM vault |
| Tampered QSA evidence log | Invalidated audit period | Critical | Append-only SQLite SHA-256 WORM vault | Hash-chain integrity failure |
| Injected third-party monitoring JS | Expanded client-side attack surface | High | Clientless `CSP report-to` design | Zero injected vendor agents |
| Missing Rust `--worker` binary | Broken scan execution | Low | Automatic Python stdlib fallback | Zero-dependency execution |
| Floating/unpinned CDN script URL | Broken SRI hash on upstream bump | Medium | Exact version pinning guidance | Automate SRI updates in CI |

## 5. Design Trade-Offs

- **Why clientless `CSP report-to` instead of an injected JS agent?** Every extra script executing in the checkout browser is another potential fourth-party compromise vector; native browser reporting costs zero bytes of executable JS.
- **Why local SQLite SHA-256 WORM vault?** QSAs demand historic evidence proving inventories and alerts operated continuously throughout the assessment period, not just on audit day.
- **Why optional Pure Safe Rust `--worker`?** Accelerates SHA-384 and canonical hashing with `#![forbid(unsafe_code)]` while keeping Python-only installs completely dependency-free.

## 6. Operational & QSA Evidence Checklist

- Pin all third-party checkout script URLs to exact immutable versions (never `latest`).
- Automate `SRI SHA-384` computation inside CI/CD whenever frontend assets rebuild.
- Maintain a documented `business_justification`, `owner`, and `approved_at` for every `AuthorizedScriptEntry`.
- Run `scan_checkout_html()` and header drift checks at least weekly (or per Targeted Risk Analysis) to satisfy Req `11.6.1`.
- Prefer hosted payment iframes (e.g., Stripe Elements) to minimize payment-page script scope.
- Never load marketing tag managers on payment pages without strict container lockouts.
- Archive the append-only SQLite SHA-256 WORM vault across the entire annual PCI assessment window.
- Keep `src/pciscript_guard/mcp_server.py` strictly on local `stdio` transport.
- Verify Rust/Python hash parity tests pass whenever modifying `rust/src/lib.rs`.
- Review `AuthorizedScriptEntry` ownership whenever engineering teams reorganize.

## 7. Packaging & Verification Layout

- `pyproject.toml`: Python `>= 3.11` package configuration and console/MCP entrypoints.
- `rust/src/lib.rs`: `#![forbid(unsafe_code)]` Pure Safe Rust `--worker` crate.
- `examples/01_quickstart.py`: Runnable end-to-end registry and scan verification example.
- `docs/spec.md`: Full PCI DSS 4.0.1 (`6.4.3` & `11.6.1`) technical specification.
- `tests/`: Automated unit, integration, and parity test suite.

## 8. Related Documentation

- [README.md](../README.md) — Quickstart, Python API, and license.
- [COMPETITIVE_RESEARCH.md](COMPETITIVE_RESEARCH.md) — Comparison vs `Jscrambler`, `Report URI`, `cside PCI Shield`, `Source Defense`, `Feroot`, and `Reflectiz`.

## 9. Extension Boundaries

- Do **not** inject proprietary JavaScript agents into merchant checkout pages.
- Do **not** add mandatory SaaS telemetry or external cloud uploads to the core scanner.
- Preserve zero runtime Python dependencies in `pyproject.toml`.
- Keep all Rust code strictly `#![forbid(unsafe_code)]`.
- Maintain strict append-only integrity on the SQLite SHA-256 WORM vault.
- Never commit real merchant payment-page tokens, cardholder data, or session cookies in fixtures.
- Preserve `MCP 2026-07-28` compliance inside `src/pciscript_guard/mcp_server.py`.
- Keep header drift detection deterministic and reproducible for CI/CD gates.
- Document any future PCI DSS v4.x updates alongside explicit requirement numbers.
- Verify all unit and parity tests pass prior to tagging releases.
- Treat any unauthorized script or weakened CSP header as a fail-closed finding.
- Keep cold startup latency fast enough for synchronous deploy verification hooks.

## Additional PCI Verification Notes

- Check `Content-Security-Policy` headers for `unsafe-inline` or `unsafe-eval` regressions.
- Validate `SRI SHA-384` hashes match byte-exact served script contents.
- Record all authorized script changes inside the append-only WORM vault.
- Confirm zero unapproved third-party analytics scripts load on checkout routes.
- Verify `pciscript_guard.get_worker_client()` falls back cleanly when `--worker` is absent.
- Test weekly `11.6.1` tamper checks in staging before production rollout.
- Keep payment-page scope minimal using hosted PSP iframes whenever possible.
- Preserve strict Apache-2.0 licensing and zero runtime Python dependencies.
