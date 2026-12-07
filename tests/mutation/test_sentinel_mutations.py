"""Mutation-style tamper tests ensuring subtle mutations are always caught."""

from __future__ import annotations

from pathlib import Path

from pci_643_script_sentinel import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    WormAuditVault,
    diff_security_headers,
    get_worker_client,
    scan_checkout_html,
)


def test_mutation_single_byte_sri_tamper_detected() -> None:
    original = b"window.Pay = { fee: 0 };"
    tampered = b"window.Pay = { fee: 1 };"
    sri = get_worker_client().sha384_sri(original)

    reg = ScriptInventoryRegistry(
        entries=[
            AuthorizedScriptEntry(
                script_id="pay-sdk",
                src_pattern="https://cdn.example/pay.js",
                sri_sha384=sri,
                business_justification="Checkout payment SDK.",
            )
        ]
    )
    html = f'<script src="https://cdn.example/pay.js" integrity="{sri}" crossorigin="anonymous"></script>'
    report = scan_checkout_html(
        html,
        registry=reg,
        external_script_contents={"https://cdn.example/pay.js": tampered},
    )
    assert report.pci_643_compliant is False
    assert report.invalid_sri_count == 1


def test_mutation_csp_weakening_detected() -> None:
    base = {
        "Content-Security-Policy": "default-src 'self'; script-src 'self'",
        "Reporting-Endpoints": 'csp="https://sentinel.example/csp"',
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
    }
    mutated = dict(base)
    mutated["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-eval'"
    diff = diff_security_headers(base, mutated)
    assert diff.pci_1161_compliant is False
    assert diff.critical_count >= 1


def test_mutation_worm_direct_file_corruption_detected(tmp_path: Path) -> None:
    db_path = tmp_path / "mutated_worm.db"
    vault = WormAuditVault(db_path)
    vault.append_event("scan", "https://shop.example/pay", {"ok": True})
    vault.append_event("scan", "https://shop.example/pay", {"ok": True})
    assert vault.verify_chain().valid is True

    # Simulate out-of-band trigger bypass / raw DB tampering by dropping trigger and modifying row
    import sqlite3

    conn = sqlite3.connect(str(db_path))
    conn.execute("DROP TRIGGER prevent_worm_update;")
    conn.execute("UPDATE worm_audit_log SET payload_json = '{\"ok\":false}' WHERE seq = 1;")
    conn.commit()
    conn.close()

    ver = vault.verify_chain()
    assert ver.valid is False
    assert ver.broken_seq == 1
