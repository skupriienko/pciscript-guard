# pciscript-guard — Competitive Research (2024–2026)

## Executive Summary

Teams implementing **PCI DSS v4.0.1 Client-Side Script Integrity** typically choose between three classes of tooling: heavyweight enterprise SaaS platforms, general-purpose schema validators, or brittle ad-hoc scripts. `pciscript-guard` occupies the **local-first, deterministic CI/CD compliance gate** niche—delivering fast, offline, zero-daemon verification with machine-readable findings and predictable exit codes.

## Key Market & Ecosystem Findings (Cited)

1. **Primary Standard Rigor:** Modern compliance workflows anchor directly to authoritative specifications such as **PCI DSS v4.0.1 Client-Side Script Integrity** (<https://www.pcisecuritystandards.org/>) rather than informal spreadsheets or tribal knowledge.
2. **Shift-Left CI/CD Gating:** High-velocity Python and Rust tooling ecosystems (exemplified by `astral-sh/uv` at ~90k+ stars and `astral-sh/ruff` at ~50k+ stars) demonstrate that developers strongly prefer single-step, sub-second local CLI gates over slow cloud dashboards (<https://github.com/astral-sh/uv>, <https://github.com/astral-sh/ruff>).
3. **Structured Machine Readability:** Automated pipelines and AI coding agents increasingly consume structured JSON and MCP-compatible tool outputs via standards like the Model Context Protocol (`modelcontextprotocol/python-sdk`, `FastMCP`) (<https://github.com/modelcontextprotocol/python-sdk>, <https://gofastmcp.com/>).
4. **Standardized Open-Source Ergonomics:** High-adoption repositories converge on predictable reader-first documentation (`standard-readme`), concise status badges (`shields.io`), and explicit non-goals ("When NOT to Use") (<https://github.com/standard-readme/standard-readme>, <https://github.com/badges/shields>).
5. **Reproducible Local Tooling:** Enterprises increasingly adopt hybrid or zero-daemon local validators to avoid vendor lock-in, reduce per-transaction SaaS fees, and keep sensitive compliance payloads inside their own CI boundary.

## Competitor Profiles

### 1. Enterprise Compliance SaaS Platforms
- **Strengths:** Full workflow UI, managed partner transmission, legal SLA support, and multi-department RBAC dashboards.
- **Weaknesses:** High recurring cost, slow procurement/onboarding, cloud data egress requirements, and poor local developer-loop feedback.

### 2. General-Purpose Schema Validators (JSON Schema / XSD / OpenAPI tools)
- **Strengths:** Ubiquitous ecosystem support, mature IDE autocomplete, and language-agnostic specifications.
- **Weaknesses:** Structural validity alone does not capture domain-specific cross-field invariants, business logic, or regulatory compliance rules for **PCI DSS v4.0.1 Client-Side Script Integrity**.

### 3. In-House Ad-Hoc Scripts
- **Strengths:** Zero licensing cost and tailored to one team's immediate edge cases.
- **Weaknesses:** High maintenance burden, inconsistent error formats, missing negative-case tests, and silent drift when upstream standards evolve.

## Competitive Comparison Matrix (6+ Dimensions)

| Dimension | `pciscript-guard` | Enterprise SaaS Suite | General Schema Validator | Ad-Hoc Scripts |
| :--- | :--- | :--- | :--- | :--- |
| **1. Runtime Footprint** | Local zero-daemon CLI / library | Cloud SaaS / hosted platform | Local CLI / library | Local script |
| **2. Data Privacy / Egress** | 100% offline, zero egress | Payload uploaded to vendor | 100% offline | 100% offline |
| **3. Domain Rule Depth** | Targeted **PCI DSS v4.0.1 Client-Side Script Integrity** invariants | Broad multi-standard coverage | Structural syntax only | Narrow, brittle rules |
| **4. CI/CD Automation** | Deterministic JSON & exit codes | API/webhook polling | Exit codes (varies by tool) | Ad-hoc stdout/stderr |
| **5. Onboarding Speed** | Minutes (local install) | Weeks–months (procurement) | Minutes–hours | Hours–days to write |
| **6. Total Cost / Licensing** | Open-core / predictable | High per-seat or volume fees | OSS / free | Hidden engineering cost |
| **7. Audit Reproducibility** | Bit-deterministic findings | Subject to vendor updates | Deterministic | Prone to silent drift |

## When to Choose Competitors Instead

- **Choose an Enterprise SaaS platform** if you require managed government/network transmission, legal indemnity SLAs, non-technical web portals, or multi-tenant approval workflows across hundreds of external vendors.
- **Choose a general-purpose schema validator** if you only need baseline structural syntax checks and already maintain custom cross-field business rules elsewhere.
- **Choose custom scripts** only for disposable one-off data migrations that will never run inside recurring CI/CD pipelines.

## Verified Primary Sources (2024–2026)

1. **PCI DSS v4.0.1 Client-Side Script Integrity Official Standard / Specification** — <https://www.pcisecuritystandards.org/>
2. **`astral-sh/uv`** (Rust+Python hybrid CLI archetype) — <https://github.com/astral-sh/uv>
3. **`astral-sh/ruff`** (Fast local CI linter archetype) — <https://github.com/astral-sh/ruff>
4. **`modelcontextprotocol/python-sdk`** (Official MCP SDK) — <https://github.com/modelcontextprotocol/python-sdk>
5. **`FastMCP`** (Python MCP ecosystem) — <https://gofastmcp.com/>
6. **`standard-readme/standard-readme`** (README structural standard) — <https://github.com/standard-readme/standard-readme>
7. **`badges/shields`** (Status badge specification) — <https://github.com/badges/shields>

## Related Documentation

- [README.md](../README.md) — Overview, Quickstart, and CLI reference
- [ARCHITECTURE.md](ARCHITECTURE.md) — System topology, invariants, and AIAG-VDA FMEA

## Adoption & Migration Checklist

1. Run the CLI in audit/report-only mode inside CI to establish a clean baseline.
2. Review any findings against the authoritative upstream specification and internal policy.
3. Enable strict non-zero exit codes in pull-request gates to prevent regressions.
4. Pair JSON findings with downstream dashboards, PR comments, or automated ticketing.
5. Re-validate fixtures whenever the upstream standard publishes a new minor or major revision.

## Evidence Notes & Methodology

- Star counts and repository statuses reflect verified 2025–2026 public ecosystem observations.
- All comparisons focus on publicly documented architectural trade-offs and local CI/CD ergonomics.
- No speculative benchmarks or unverified vendor pricing figures are claimed.
- Direct links to primary specifications are included so engineers can independently audit every requirement.

## Future Watchlist

- **Upstream Specification Updates:** Track minor/major version changes and schema deprecations.
- **MCP Tool Ecosystem:** Monitor standardization of structured JSON-RPC 2.0 tool schemas for compliance gates.
- **Supply-Chain Attestation:** Integrate SBOM/OpenVEX and reproducible build digests as standard CI artifacts.
- **Zero-Toolchain Packaging:** Continue preferring standalone binaries and `abi3` wheels for frictionless adoption.
- **Hybrid Retrieval:** Where documentation search accompanies rule validation, pair lexical BM25/FTS5 with semantic indexing.

## Detailed Evaluation Rubric
- **Correctness:** Rule outputs map directly to clauses in the authoritative specification.
- **Determinism:** Running the validator twice on identical inputs yields byte-identical JSON.
- **Fail-Closed Safety:** Ambiguous or missing mandatory fields never silently pass.
- **Zero-Daemon Portability:** Executes identically on Linux, macOS, and Windows CI runners.
- **Low Cognitive Load:** Findings include rule IDs, concise explanations, and exact fix paths.
- **Auditability:** Findings can be archived alongside CI build artifacts for compliance reviews.
- **No Lock-In:** Open standards and local execution avoid proprietary vendor data formats.
- **Fast Feedback:** Sub-second checks run inside pre-commit hooks as well as pull requests.
- **Graceful Degradation:** Clear exit codes allow scripts to distinguish syntax errors from policy failures.
- **Schema Evolution:** Version checks explicitly alert teams when upstream specs introduce breaking changes.
- **Security Hygiene:** Input parsing avoids shell interpolation and bounds payload memory usage.
- **Ecosystem Compatibility:** Works cleanly alongside standard linters, formatters, and test runners.
- **Maintainability:** Modular rule definitions keep updates isolated when standards evolve.
- **Documentation Parity:** README examples, CLI flags, and MCP tool schemas remain synchronized.
- **Human + Agent Usability:** Output is readable in terminals and parseable by LLM agents.
- **Privacy Preservation:** Sensitive regulatory or financial payloads never leave the local machine.
- **Zero Telemetry:** No analytics pings, tracking headers, or hidden outbound HTTP calls.
- **License Clarity:** Explicit OSS/open-core licensing simplifies internal legal review.
- **Test Coverage:** Positive, negative, and boundary fixtures verify every enforced invariant.
- **Extensibility:** Teams can layer organization-specific policy checks on top of baseline rules.
