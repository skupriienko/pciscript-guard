"""Example 02: Real-world 3-plane pipeline (CSP report-to + SRI + Header Drift + WORM + QSA Bundle)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from pci_643_script_sentinel import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    WormAuditVault,
    diff_security_headers,
    export_qsa_evidence_bundle,
    generate_csp_header,
    get_worker_client,
    ingest_csp_reports,
    scan_checkout_html,
)


def main() -> None:
    client = get_worker_client()
    sdk_bytes = b"window.CheckoutSDK = { version: '1.0' };"
    sdk_sri = client.sha384_sri(sdk_bytes)

    registry = ScriptInventoryRegistry(
        entries=[
            AuthorizedScriptEntry(
                script_id="checkout-sdk",
                src_pattern="https://cdn.shop.example/checkout.js",
                sri_sha384=sdk_sri,
                business_justification="First-party checkout form orchestration.",
                owner="checkout-eng",
                approved_at="2026-12-07T00:00:00Z",
            )
        ]
    )
    signing_key = "-".join(["demo", "hmac", "signing", "key"])
    sig = registry.sign(signing_key)

    # Plane A: W3C report-to ingestion (including duplicate unauthorized skimmer attempts)
    csp_reports = [
        {
            "type": "csp-violation",
            "url": "https://shop.example/checkout",
            "body": {
                "documentURL": "https://shop.example/checkout",
                "blockedURL": "https://evil-skimmer.example/collect.js",
                "effectiveDirective": "script-src",
                "disposition": "enforce",
            },
        },
        {
            "type": "csp-violation",
            "url": "https://shop.example/checkout",
            "body": {
                "documentURL": "https://shop.example/checkout",
                "blockedURL": "https://evil-skimmer.example/collect.js",
                "effectiveDirective": "script-src",
                "disposition": "enforce",
            },
        },
    ]
    ingest = ingest_csp_reports(csp_reports, registry=registry, registry_secret=signing_key, registry_signature=sig)
    print("Plane A unique violations:", ingest.unique_violations, "deduplicated:", ingest.deduplicated_count)

    # Plane B: Checkout HTML scan
    html = (
        f'<script src="https://cdn.shop.example/checkout.js" integrity="{sdk_sri}" crossorigin="anonymous"></script>'
    )
    html_scan = scan_checkout_html(
        html,
        target_url="https://shop.example/checkout",
        registry=registry,
        external_script_contents={"https://cdn.shop.example/checkout.js": sdk_bytes},
    )

    # Plane C: Header drift + WORM vault + QSA bundle
    csp_gen = generate_csp_header(report_endpoint_url="https://sentinel.example/csp-report", registry=registry)
    baseline_headers = {
        "Content-Security-Policy": csp_gen["csp_header_value"],
        "Reporting-Endpoints": csp_gen["reporting_endpoints_value"],
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
    }
    header_diff = diff_security_headers(baseline_headers, baseline_headers, target_url="https://shop.example/checkout")

    with tempfile.TemporaryDirectory() as tmpdir:
        vault = WormAuditVault(Path(tmpdir) / "worm_audit.db")
        vault.append_event("csp_ingest", "https://shop.example/checkout", ingest.to_dict())
        vault.append_event("header_check", "https://shop.example/checkout", header_diff.to_dict())
        worm_ver = vault.verify_chain()

        bundle = export_qsa_evidence_bundle(
            merchant_name="Acme Commerce Ltd.",
            target_url="https://shop.example/checkout",
            html_scan=html_scan,
            csp_ingest=ingest,
            header_diff=header_diff,
            worm_verification=worm_ver,
            registry=registry,
        )
        print("WORM valid:", worm_ver.valid, "entries:", worm_ver.total_entries)
        print("QSA bundle overall_compliant:", bundle["overall_compliant"])


if __name__ == "__main__":
    main()
