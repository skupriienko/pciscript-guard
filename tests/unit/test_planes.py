"""Unit tests for Plane A (CSP), Plane B (SRI/HTML), Plane C (Headers/WORM/QSA), and license guard."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from pathlib import Path

import pytest

from pci_643_script_sentinel import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    WormAuditVault,
    check_license,
    diff_security_headers,
    export_qsa_evidence_bundle,
    generate_csp_header,
    get_worker_client,
    ingest_csp_reports,
    require_commercial_license,
    scan_checkout_html,
)


def _dynamic_token(payload: str, secret: str) -> str:
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def test_plane_a_report_to_and_legacy_csp_dedup(sample_registry: ScriptInventoryRegistry) -> None:
    secret = "unit-test-hmac-secret"
    sig = sample_registry.sign(secret)
    assert sample_registry.verify_signature(secret, sig)
    assert not sample_registry.verify_signature(secret, "0" * 64)

    payload = [
        {
            "type": "csp-violation",
            "url": "https://shop.example/checkout",
            "body": {
                "documentURL": "https://shop.example/checkout",
                "blockedURL": "https://evil.example/skim.js",
                "effectiveDirective": "script-src",
                "disposition": "enforce",
            },
        },
        {
            "csp-report": {
                "document-uri": "https://shop.example/checkout",
                "blocked-uri": "https://evil.example/skim.js",
                "effective-directive": "script-src",
                "violated-directive": "script-src",
                "disposition": "enforce",
            }
        },
        {
            "type": "csp-violation",
            "url": "https://shop.example/checkout",
            "body": {
                "documentURL": "https://shop.example/checkout",
                "blockedURL": "https://js.stripe.com/v3/stripe.js",
                "effectiveDirective": "script-src",
                "disposition": "report",
            },
        },
    ]

    res = ingest_csp_reports(
        payload,
        registry=sample_registry,
        registry_secret=secret,
        registry_signature=sig,
    )
    assert res.registry_verified is True
    assert res.total_received == 3
    assert res.unique_violations == 2
    assert res.deduplicated_count == 1
    assert res.unauthorized_count == 1
    assert res.authorized_count == 1


def test_plane_b_compliant_and_non_compliant_html(
    sample_registry: ScriptInventoryRegistry,
    sample_script_bytes: bytes,
) -> None:
    sri = get_worker_client().sha384_sri(sample_script_bytes)
    good_html = (
        f'<script src="https://js.stripe.com/v3/stripe.js" integrity="{sri}" crossorigin="anonymous"></script>'
        '<script type="application/ld+json">{"@type":"Order"}</script>'
    )
    good_report = scan_checkout_html(
        good_html,
        target_url="https://shop.example/checkout",
        registry=sample_registry,
        external_script_contents={"https://js.stripe.com/v3/stripe.js": sample_script_bytes},
    )
    assert good_report.pci_643_compliant is True
    assert good_report.missing_sri_count == 0
    assert good_report.unauthorized_count == 0

    bad_html = (
        '<button onclick="steal()">Pay</button>'
        '<script src="https://js.stripe.com/v3/stripe.js"></script>'
        "<script>eval('alert(1)')</script>"
    )
    bad_report = scan_checkout_html(bad_html, registry=sample_registry)
    assert bad_report.pci_643_compliant is False
    assert bad_report.missing_sri_count == 1
    assert bad_report.missing_crossorigin_count == 1
    assert bad_report.inline_risk_count >= 2


def test_plane_b_missing_justification_flagged() -> None:
    reg = ScriptInventoryRegistry(
        entries=[
            AuthorizedScriptEntry(
                script_id="no-reason",
                src_pattern="https://cdn.example/app.js",
                business_justification="   ",
            )
        ]
    )
    sri = get_worker_client().sha384_sri(b"console.log(1)")
    html = f'<script src="https://cdn.example/app.js" integrity="{sri}" crossorigin="anonymous"></script>'
    report = scan_checkout_html(html, registry=reg)
    assert report.pci_643_compliant is False
    assert report.missing_justification_count == 1


def test_plane_c_header_drift_and_worm_vault(tmp_path: Path) -> None:
    baseline = {
        "Content-Security-Policy": "default-src 'self'; script-src 'self'",
        "Reporting-Endpoints": 'pci-643-csp="https://sentinel.example/csp"',
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
    }
    clean = diff_security_headers(baseline, baseline)
    assert clean.pci_1161_compliant is True
    assert clean.drift_detected is False

    tampered = dict(baseline)
    tampered["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'"
    tampered.pop("X-Frame-Options")
    drifted = diff_security_headers(baseline, tampered)
    assert drifted.pci_1161_compliant is False
    assert drifted.drift_detected is True
    assert drifted.critical_count >= 1

    db_path = tmp_path / "worm.db"
    vault = WormAuditVault(db_path)
    e1 = vault.append_event("header_check", "https://shop.example/pay", clean.to_dict())
    e2 = vault.append_event("header_drift", "https://shop.example/pay", drifted.to_dict())
    assert e2.prev_hash == e1.entry_hash
    ver = vault.verify_chain()
    assert ver.valid is True
    assert ver.total_entries == 2

    # SQLite BEFORE UPDATE trigger must block direct mutation
    conn = sqlite3.connect(str(db_path))
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE worm_audit_log SET event_type = 'tampered' WHERE seq = 1;")
    conn.close()


def test_generate_csp_and_qsa_bundle(tmp_path: Path, sample_registry: ScriptInventoryRegistry) -> None:
    gen = generate_csp_header(
        report_endpoint_url="https://sentinel.example/csp",
        registry=sample_registry,
    )
    assert "https://js.stripe.com" in gen["csp_header_value"]
    assert "Reporting-Endpoints" in gen["cloudflare_headers_snippet"]
    assert "add_header Content-Security-Policy" in gen["nginx_snippet"]

    vault = WormAuditVault(tmp_path / "bundle.db")
    vault.append_event("init", "https://shop.example/pay", {"ok": True})
    bundle = export_qsa_evidence_bundle(
        merchant_name="Acme Corp",
        target_url="https://shop.example/pay",
        worm_verification=vault.verify_chain(),
        registry=sample_registry,
    )
    assert bundle["overall_compliant"] is True
    assert "Acme Corp" in bundle["markdown"]


def test_license_guard_dual_contour() -> None:
    open_status = check_license(enforce=False)
    assert open_status.valid is True
    assert open_status.tier == "community_apache2"

    missing = check_license(token="", enforce=True)
    assert missing.valid is False

    secret = "seed-secret-key"
    tok = _dynamic_token("merchant-001", secret)
    signed = check_license(token=tok, signing_secret=secret, enforce=True)
    assert signed.valid is True
    assert signed.tier == "commercial_seed_129"

    dyn_key = "pci643_live_" + ("x" * 16)
    fmt = check_license(token=dyn_key, enforce=True)
    assert fmt.valid is True

    with pytest.raises(PermissionError):
        require_commercial_license(token="bad", signing_secret=secret, enforce=True)
