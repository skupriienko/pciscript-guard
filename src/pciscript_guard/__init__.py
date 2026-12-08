"""Clientless PCI DSS 4.0.1 (6.4.3 & 11.6.1) Script, CSP report-to, SRI SHA-384 & WORM Sentinel."""

from __future__ import annotations

from .license_guard import LicenseStatus, check_license, require_commercial_license, verify_signed_token
from .models import (
    HEADER_CANONICAL_NAMES,
    MONITORED_SECURITY_HEADERS,
    AuthorizedScriptEntry,
    CspIngestResult,
    CspViolationReport,
    ExtractedScript,
    HeaderDiffReport,
    HeaderDriftFinding,
    HtmlScanReport,
    WormAuditEntry,
    WormVerificationResult,
)
from .plane_a_csp import ScriptInventoryRegistry, ingest_csp_reports
from .plane_b_sri import scan_checkout_html
from .plane_c_worm import (
    GENESIS_HASH,
    WormAuditVault,
    diff_security_headers,
    export_qsa_evidence_bundle,
    generate_csp_header,
)
from .rust_core import RustWorkerClient, find_worker_binary, get_worker_client

__version__ = "1.0.1"

__all__ = [
    "GENESIS_HASH",
    "HEADER_CANONICAL_NAMES",
    "MONITORED_SECURITY_HEADERS",
    "AuthorizedScriptEntry",
    "CspIngestResult",
    "CspViolationReport",
    "ExtractedScript",
    "HeaderDiffReport",
    "HeaderDriftFinding",
    "HtmlScanReport",
    "LicenseStatus",
    "RustWorkerClient",
    "ScriptInventoryRegistry",
    "WormAuditEntry",
    "WormAuditVault",
    "WormVerificationResult",
    "__version__",
    "check_license",
    "diff_security_headers",
    "export_qsa_evidence_bundle",
    "find_worker_binary",
    "generate_csp_header",
    "get_worker_client",
    "ingest_csp_reports",
    "require_commercial_license",
    "scan_checkout_html",
    "verify_signed_token",
]
