"""Property-based tests verifying determinism, idempotence, and Rust/Python equivalence."""

from __future__ import annotations

from pci_643_script_sentinel import RustWorkerClient, diff_security_headers, ingest_csp_reports
from pci_643_script_sentinel.rust_core import fallback


def test_property_rust_and_python_hash_equivalence() -> None:
    samples = [
        b"",
        b"abc",
        b"window.Stripe = {};",
        b'{"blockedURL":"https://evil.example/a.js"}\n' * 10,
        bytes(range(256)),
    ]
    with RustWorkerClient() as client:
        for data in samples:
            assert client.sha256_hex(data) == fallback.sha256_hex(data)
            sri = client.sha384_sri(data)
            assert sri == fallback.sha384_sri(data)
            assert sri.startswith("sha384-")


def test_property_csp_dedup_idempotence() -> None:
    report = {
        "type": "csp-violation",
        "url": "https://shop.example/checkout",
        "body": {
            "documentURL": "https://shop.example/checkout",
            "blockedURL": "https://attacker.example/magecart.js",
            "effectiveDirective": "script-src",
            "disposition": "enforce",
        },
    }
    for count in (1, 2, 5, 10):
        res = ingest_csp_reports([report] * count)
        assert res.total_received == count
        assert res.unique_violations == 1
        assert res.deduplicated_count == count - 1
        assert res.reports[0].occurrence_count == count


def test_property_header_diff_reflexivity() -> None:
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "Reporting-Endpoints": 'csp="https://sentinel.example/csp"',
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    }
    diff = diff_security_headers(headers, headers)
    assert diff.drift_detected is False
    assert diff.pci_1161_compliant is True
    assert diff.critical_count == 0
    assert diff.warning_count == 0
