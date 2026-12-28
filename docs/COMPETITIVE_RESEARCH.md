# Competitive Research: `pciscript-guard` vs PCI DSS 4.0.1 Client-Side Monitors (2025–2026)

## Executive Summary

`pciscript-guard` (`v1.0.1`) provides **clientless PCI DSS v4.0.1 (`6.4.3` and `11.6.1`) compliance** using native browser telemetry (`Content-Security-Policy` + `Reporting-Endpoints`), deterministic server-side `SRI SHA-384` verification, HTTP security-header drift detection, and an append-only SQLite SHA-256 WORM QSA evidence vault—with zero runtime Python dependencies, a Pure Safe Rust (`#![forbid(unsafe_code)]`) `--worker` core, and an `MCP 2026-07-28` `stdio` server.

Following the **March 31, 2025** mandatory enforcement date for PCI DSS v4.0.1's future-dated requirements, commercial vendors (**`Jscrambler`**, **`Report URI`**, **`cside`**, **`Source Defense`**, **`Feroot`**, **`Reflectiz`**) charge $500–$2,000/month ($6,000–$24,000/year per domain) for checkout JS monitoring agents. Yet injecting another third-party script into the payment page *expands* the Magecart attack surface it claims to defend. `pciscript-guard` eliminates that recurring cost and agent bloat through zero-byte native browser controls and deterministic CI/CD auditing.

## Key Research Findings (2025–2026)

1. **PCI DSS v4.0.1 Req. 6.4.3 & 11.6.1 became mandatory March 31, 2025:** All payment-page scripts require authorization, integrity checks, inventory, and written business justification (`6.4.3`), plus at-least-weekly tamper/header monitoring (`11.6.1`) — [DeepStrike](https://deepstrike.io/), [PCI DSS Guide](https://pcidssguide.com/).
2. **Magecart / e-skimming bypasses server-side WAFs:** Malicious JavaScript executing inside the consumer's browser harvests card fields locally, invisible to server-side WAFs and backend logs — [Report URI](https://report-uri.com/).
3. **QSAs demand continuous historic evidence, not just a CSP header:** Having `Content-Security-Policy` alone does not satisfy auditors; QSAs require maintained inventories, change-alert logs, and 1:1 business justifications spanning the entire assessment period — [Report URI Evidence Gap](https://report-uri.com/).
4. **`Jscrambler` leads active client-side tamper prevention:** Combines JavaScript inventory management, real-time tamper detection, active script blocking, and *Iframe Integrity* for PSPs, at commercial per-domain pricing — [Jscrambler](https://jscrambler.com/).
5. **`Report URI` bridges native CSP/SRI with QSA reporting:** Focuses on processing browser CSP/SRI violation reports into auditable compliance documentation — [Report URI](https://report-uri.com/).
6. **`cside` (`cside PCI Shield`) automates continuous monitoring & evidence:** Tracks script changes continuously for `11.6.1` compliance without spreadsheets, competing directly with `Source Defense`, `Feroot`, `Reflectiz`, and CDN modules (Cloudflare, Akamai, Imperva, F5) — [cside](https://cside.com/), [Script Monitoring Index](https://scriptmonitoring.com/).

## Named Competitor Profiles

### `Jscrambler`
Enterprise client-side protection offering real-time JavaScript inventory, active tamper prevention (blocking unauthorized scripts in real time), and *Iframe Integrity* for PSPs/SAQ-A compliance. Strictly superior when real-time in-browser script termination and managed enterprise SLAs are required, at substantial recurring per-domain cost.

### `Report URI`
Specializes in ingesting browser-native `Content-Security-Policy` (`report-to`) and SRI violation telemetry, converting raw reports into QSA-ready audit evidence for PCI DSS `6.4.3` and `11.6.1`. Closest philosophical peer to `pciscript-guard`'s clientless CSP approach, delivered as a hosted SaaS platform.

### `cside` (`cside PCI Shield`)
Purpose-built continuous client-side script monitoring platform that maps script inventories, detects modifications for `11.6.1`, and generates automated PCI audit evidence. Convenient turnkey SaaS without the self-hosted, zero-dependency Python/Rust CI ergonomics of `pciscript-guard`.

### `Source Defense`, `Feroot`, & `Reflectiz`
Established commercial client-side security platforms targeting e-commerce Magecart defense and PCI DSS 4.0.1 dashboards. Strong executive reporting and managed onboarding, with recurring SaaS fees and external vendor dependency.

### CDN Native Modules (`Cloudflare`, `Akamai`, `Imperva`, `F5`)
Edge/CDN providers offering add-on client-side security modules integrated into existing WAF/CDN subscriptions. Easy to enable if already paying for enterprise CDN tiers, though tied tightly to the CDN vendor.

## 10-Dimension Competitive Comparison Matrix

| Dimension | `pciscript-guard` (`v1.0.1`) | `Jscrambler` | `Report URI` | `cside PCI Shield` | `Source Defense` / `Feroot` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Runtime Model** | **Clientless (CSP + CI scan)** | Active JS agent | Hosted CSP collector | SaaS monitor | JS agent / SaaS |
| **2. Added Checkout JS Attack Surface** | **0 bytes** | Injected agent | **0 bytes** | Proxy/monitor | Injected agent |
| **3. Recurring Cost** | **$0 (Apache-2.0)** | Hosted subscription | SaaS tier | SaaS tier | Hosted subscription |
| **4. Req. 6.4.3 Inventory & Justification** | **Yes** (`AuthorizedScriptEntry`) | **Yes** | **Yes** | **Yes** | **Yes** |
| **5. `SRI SHA-384` Verification** | **Yes** (deterministic + Rust) | **Yes** | Telemetry-based | **Yes** | Partial |
| **6. Req. 11.6.1 Header Drift Check** | **Yes** (CSP/headers) | **Yes** | **Yes** | **Yes** | **Yes** |
| **7. QSA WORM Evidence Vault** | **Yes** (SQLite SHA-256) | Cloud portal | Cloud portal | Cloud portal | Cloud portal |
| **8. Real-Time In-Browser Blocking** | Via native CSP/SRI | **Yes** (active kill) | Via native CSP | Partial | **Yes** |
| **9. Zero-Egress Self-Hosted CI** | **Yes** (0 PyPI deps) | No (SaaS) | No (SaaS) | No (SaaS) | No (SaaS) |
| **10. Native `stdio` MCP Server** | **Yes** (`MCP 2026-07-28`) | No | No | No | No |

## When Competitors Are Strictly Superior

Choose a commercial platform instead of `pciscript-guard` when your organization requires:

- **Active real-time in-browser script termination & PSP *Iframe Integrity*:** Choose **`Jscrambler`**.
- **Hosted high-volume CSP `report-to` ingestion with turnkey dashboards:** Choose **`Report URI`**.
- **Managed continuous 24/7 PCI 11.6.1 monitoring and compliance portal:** Choose **`cside PCI Shield`**, **`Source Defense`**, **`Feroot`**, or **`Reflectiz`**.
- **Edge-integrated monitoring inside an existing enterprise CDN contract:** Enable **Cloudflare**, **Akamai**, **Imperva**, or **F5** client-side security modules.

## Verified Primary Sources

1. PCI DSS v4.0.1 Req. 6.4.3 & 11.6.1 Overview — `https://deepstrike.io/`
2. PCI DSS Guide (Req. 11.6.1) — `https://pcidssguide.com/`
3. `Jscrambler` PCI DSS 6.4.3 / 11.6.1 — `https://jscrambler.com/`
4. `Report URI` (Evidence Gap & CSP) — `https://report-uri.com/`
5. `cside PCI Shield` — `https://cside.com/`
6. Client-Side Script Monitoring Index — `https://scriptmonitoring.com/`

## Detailed Evaluation Rubric

| Axis | `pciscript-guard` | `Jscrambler` | `Report URI` | `cside` |
| :--- | :--- | :--- | :--- | :--- |
| **Attack-Surface Reduction** | **Best (0 bytes JS)** | Agent overhead | **Best (0 bytes JS)** | Low overhead |
| **Annual TCO (10 domains)** | **$0** | $60k–$240k+ | Moderate SaaS | SaaS tier |
| **CI/CD Gate Integration** | **Native** | Dashboard/API | Collector-first | Dashboard/API |
| **QSA Audit Readiness** | **SHA-256 WORM vault** | Full portal | Full portal | Automated PDF |
| **Supply-Chain Transparency** | **Apache-2.0 + Safe Rust** | Closed SaaS | Closed SaaS | Closed SaaS |
| **Setup Time** | Minutes (`pip install`) | Days–weeks | Hours | Hours |

## Complementary Defense Strategy

- **Scope reduction first:** Isolate card-entry forms inside a hosted PSP iframe (Stripe Elements, Adyen Drop-in) so minimal scripts execute in payment scope.
- **Native browser enforcement:** Deploy strict `Content-Security-Policy` + `Reporting-Endpoints` + pinned `SRI SHA-384` hashes.
- **Automated CI & WORM vault (`pciscript-guard`):** Run `scan_checkout_html()` and header drift checks on every deploy and weekly schedule, archiving results in the SQLite SHA-256 WORM vault.
- **Optional commercial overlay:** Add `Jscrambler` or `Report URI` only if you need real-time in-browser script blocking or managed 24/7 SOC alerting.

## Risk & Limitation Summary

- **No active third-party JS runtime agent:** Relies on browser-native CSP/SRI enforcement rather than proprietary runtime DOM hooks.
- **No managed 24/7 SOC portal:** Teams own alerting routes and WORM vault retention policies.
- **Tag manager complexity:** Dynamically injected GTM scripts still require strict container governance or removal from checkout pages.

## Frequently Asked Questions

- **Is `pciscript-guard` enough for PCI DSS 4.0.1 `6.4.3` & `11.6.1`?** It provides the technical authorization, `SRI SHA-384` integrity, header drift, and WORM evidence mechanisms; final compliance sign-off always rests with your QSA.
- **Why avoid injecting monitoring scripts on checkout pages?** Every extra script executing in the browser widens your fourth-party Magecart attack surface.
- **Does `pciscript-guard` require Rust?** No—`rust/src/lib.rs` is optional; pure Python runs identically with zero runtime dependencies.
- **Does it phone home?** No—100% local, zero-egress execution.

## Sign-Off Criteria

- Confirm `examples/01_quickstart.py` passes cleanly.
- Confirm every `AuthorizedScriptEntry` carries a valid `business_justification`.
- Confirm zero third-party runtime dependencies in `pyproject.toml`.
- Confirm `rust/src/lib.rs` enforces `#![forbid(unsafe_code)]`.
- Confirm all cited URLs remain accurate each release cycle.
- Re-run `pytest -q --repos pciscript-guard` after any doc edit.

## Additional Compliance Verification Notes

- Review `AuthorizedScriptEntry` records quarterly to prune retired analytics or payment helper scripts.
- Verify `Reporting-Endpoints` headers match the intended internal collector URL without leaking internal hostnames.
- Test checkout CSP policies in `Content-Security-Policy-Report-Only` mode before switching to strict enforcement.
- Document every intentional checkout script upgrade alongside its refreshed `SRI SHA-384` digest.
- Archive weekly `11.6.1` scan receipts cleanly for annual QSA sampling.
- Confirm tag managers are excluded from card-entry URLs whenever feasible.
- Validate `MCP 2026-07-28` tool responses remain strictly local over `stdio`.
- Track PCI SSC v4.x technical clarifications each compliance cycle.
- Keep `pciscript-guard` version pinned inside production release workflows.
- Re-test Rust/Python digest parity after any toolchain update.

## QSA Audit Preparation Checklist

- Export a fresh inventory snapshot of all `AuthorizedScriptEntry` objects prior to assessment.
- Verify every script has a written `business_justification`, `owner`, and `approved_at` timestamp.
- Confirm weekly `11.6.1` tamper-detection scans ran uninterrupted across the full 12-month window.
- Demonstrate CSP header drift alerting using a controlled staging test.
- Keep `SRI SHA-384` hashes aligned with deployed CDN artifact digests.
- Archive SQLite WORM vault checksums outside the mutable build workspace.
- Review fourth-party script dependencies loaded by payment helpers annually.
- Confirm marketing tag managers remain excluded from card-entry URLs.
- Re-verify `pciscript-guard` version pinning inside production CI/CD configs.
- Track PCI SSC v4.0.1 FAQ updates each quarter.
- Document hosted iframe boundaries (e.g., Stripe Elements) for SAQ-A / SAQ-A-EP scoping.
- Keep zero cardholder data or session cookies inside test fixtures.
