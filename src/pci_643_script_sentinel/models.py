"""Canonical data models and PCI DSS 4.0.1 (6.4.3 & 11.6.1) constants."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

MONITORED_SECURITY_HEADERS: tuple[str, ...] = (
    "content-security-policy",
    "reporting-endpoints",
    "strict-transport-security",
    "x-frame-options",
    "referrer-policy",
    "x-content-type-options",
)

HEADER_CANONICAL_NAMES: dict[str, str] = {
    "content-security-policy": "Content-Security-Policy",
    "reporting-endpoints": "Reporting-Endpoints",
    "strict-transport-security": "Strict-Transport-Security",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "x-content-type-options": "X-Content-Type-Options",
}


@dataclass(slots=True)
class AuthorizedScriptEntry:
    """Signed allowlist entry with 1:1 PCI DSS 6.4.3 business justification."""

    script_id: str
    src_pattern: str = ""
    sri_sha384: str = ""
    business_justification: str = ""
    owner: str = ""
    approved_at: str = ""
    allow_inline: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry to a JSON-compatible dict."""
        return asdict(self)


@dataclass(slots=True)
class CspViolationReport:
    """Normalized CSP violation report from ``report-to`` or ``csp-report``."""

    fingerprint: str
    report_format: str
    document_uri: str
    blocked_uri: str
    effective_directive: str
    violated_directive: str
    disposition: str
    source_file: str = ""
    line_number: int | None = None
    script_sample: str = ""
    authorized: bool = False
    matched_script_id: str | None = None
    occurrence_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize violation report to a JSON-compatible dict."""
        return asdict(self)


@dataclass(slots=True)
class CspIngestResult:
    """Result of Plane A clientless CSP report ingestion and deduplication."""

    total_received: int
    unique_violations: int
    deduplicated_count: int
    unauthorized_count: int
    authorized_count: int
    registry_verified: bool
    reports: list[CspViolationReport] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize ingest result to a JSON-compatible dict."""
        return {
            "total_received": self.total_received,
            "unique_violations": self.unique_violations,
            "deduplicated_count": self.deduplicated_count,
            "unauthorized_count": self.unauthorized_count,
            "authorized_count": self.authorized_count,
            "registry_verified": self.registry_verified,
            "reports": [r.to_dict() for r in self.reports],
        }


@dataclass(slots=True)
class ExtractedScript:
    """Single ``<script>`` tag extracted from a checkout HTML document."""

    tag_index: int
    src: str
    is_inline: bool
    integrity: str
    crossorigin: str
    nonce: str
    script_type: str
    computed_sha384: str
    sri_valid: bool | None
    authorized: bool
    matched_script_id: str | None
    justification_present: bool
    inline_event_handlers: list[str] = field(default_factory=list)
    dynamic_exec_patterns: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize extracted script metadata to a JSON-compatible dict."""
        return asdict(self)


@dataclass(slots=True)
class HtmlScanReport:
    """Plane B PCI DSS 6.4.3 checkout HTML script & SRI SHA-384 scan report."""

    target_url: str
    total_scripts: int
    external_scripts: int
    inline_scripts: int
    missing_sri_count: int
    invalid_sri_count: int
    missing_crossorigin_count: int
    unauthorized_count: int
    missing_justification_count: int
    inline_risk_count: int
    pci_643_compliant: bool
    inline_event_attributes: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    scripts: list[ExtractedScript] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize HTML scan report to a JSON-compatible dict."""
        return {
            "target_url": self.target_url,
            "total_scripts": self.total_scripts,
            "external_scripts": self.external_scripts,
            "inline_scripts": self.inline_scripts,
            "missing_sri_count": self.missing_sri_count,
            "invalid_sri_count": self.invalid_sri_count,
            "missing_crossorigin_count": self.missing_crossorigin_count,
            "unauthorized_count": self.unauthorized_count,
            "missing_justification_count": self.missing_justification_count,
            "inline_risk_count": self.inline_risk_count,
            "pci_643_compliant": self.pci_643_compliant,
            "inline_event_attributes": list(self.inline_event_attributes),
            "findings": list(self.findings),
            "scripts": [s.to_dict() for s in self.scripts],
        }


@dataclass(slots=True)
class HeaderDriftFinding:
    """Single HTTP security-header drift finding for PCI DSS 11.6.1."""

    header: str
    status: str
    severity: str
    baseline_value: str
    observed_value: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize header drift finding to a JSON-compatible dict."""
        return asdict(self)


@dataclass(slots=True)
class HeaderDiffReport:
    """Plane C PCI DSS 11.6.1 payment-page HTTP security-header drift report."""

    target_url: str
    drift_detected: bool
    critical_count: int
    warning_count: int
    pci_1161_compliant: bool
    findings: list[HeaderDriftFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize header diff report to a JSON-compatible dict."""
        return {
            "target_url": self.target_url,
            "drift_detected": self.drift_detected,
            "critical_count": self.critical_count,
            "warning_count": self.warning_count,
            "pci_1161_compliant": self.pci_1161_compliant,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class WormAuditEntry:
    """Single append-only SHA-256 hash-chained WORM audit record."""

    seq: int
    recorded_at: str
    event_type: str
    target_url: str
    payload_sha256: str
    prev_hash: str
    entry_hash: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize WORM audit entry to a JSON-compatible dict."""
        return asdict(self)


@dataclass(slots=True)
class WormVerificationResult:
    """Verification result for the SQLite WAL SHA-256 WORM audit chain."""

    valid: bool
    total_entries: int
    broken_seq: int | None
    head_hash: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize WORM verification result to a JSON-compatible dict."""
        return asdict(self)
