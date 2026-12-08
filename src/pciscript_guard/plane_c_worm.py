"""Plane C (PCI DSS 11.6.1): HTTP security-header drift detector, SQLite WAL WORM vault, QSA bundle & CSP generator."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import (
    HEADER_CANONICAL_NAMES,
    MONITORED_SECURITY_HEADERS,
    CspIngestResult,
    HeaderDiffReport,
    HeaderDriftFinding,
    HtmlScanReport,
    WormAuditEntry,
    WormVerificationResult,
)
from .plane_a_csp import ScriptInventoryRegistry
from .rust_core import RustWorkerClient, get_worker_client

GENESIS_HASH = "0" * 64
_CRITICAL_HEADERS = frozenset({"content-security-policy", "reporting-endpoints", "strict-transport-security"})


def _normalize_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k.strip().lower(): " ".join(v.strip().split()) for k, v in headers.items()}


def diff_security_headers(
    baseline_headers: dict[str, str],
    observed_headers: dict[str, str],
    *,
    target_url: str = "https://checkout.example/pay",
) -> HeaderDiffReport:
    """Detect PCI DSS 11.6.1 drift across monitored payment-page HTTP security headers."""
    base = _normalize_headers(baseline_headers)
    obs = _normalize_headers(observed_headers)

    findings: list[HeaderDriftFinding] = []
    critical_count = 0
    warning_count = 0

    for key in MONITORED_SECURITY_HEADERS:
        canonical = HEADER_CANONICAL_NAMES[key]
        b_val = base.get(key, "")
        o_val = obs.get(key, "")

        if b_val == o_val:
            if not b_val:
                severity = "critical" if key in _CRITICAL_HEADERS else "warning"
                if severity == "critical":
                    critical_count += 1
                else:
                    warning_count += 1
                findings.append(
                    HeaderDriftFinding(
                        header=canonical,
                        status="missing",
                        severity=severity,
                        baseline_value="",
                        observed_value="",
                        detail=f"Required security header '{canonical}' is absent in both baseline and observed.",
                    )
                )
            continue

        if b_val and not o_val:
            severity = "critical" if key in _CRITICAL_HEADERS else "warning"
            if severity == "critical":
                critical_count += 1
            else:
                warning_count += 1
            findings.append(
                HeaderDriftFinding(
                    header=canonical,
                    status="removed",
                    severity=severity,
                    baseline_value=b_val,
                    observed_value="",
                    detail=f"Security header '{canonical}' was removed from payment page response.",
                )
            )
            continue

        if not b_val and o_val:
            warning_count += 1
            findings.append(
                HeaderDriftFinding(
                    header=canonical,
                    status="added",
                    severity="warning",
                    baseline_value="",
                    observed_value=o_val,
                    detail=f"Security header '{canonical}' was added compared to baseline.",
                )
            )
            continue

        # Both present but modified
        weakened = key == "content-security-policy" and any(
            token in o_val.lower() and token not in b_val.lower()
            for token in ("'unsafe-inline'", "'unsafe-eval'", "script-src *", "http:")
        )
        severity = "critical" if (key in _CRITICAL_HEADERS or weakened) else "warning"
        if severity == "critical":
            critical_count += 1
        else:
            warning_count += 1
        findings.append(
            HeaderDriftFinding(
                header=canonical,
                status="modified",
                severity=severity,
                baseline_value=b_val,
                observed_value=o_val,
                detail=f"Security header '{canonical}' drifted from baseline.",
            )
        )

    drift_detected = any(f.status in {"removed", "modified", "added"} for f in findings)
    compliant = critical_count == 0 and not drift_detected
    return HeaderDiffReport(
        target_url=target_url,
        drift_detected=drift_detected,
        critical_count=critical_count,
        warning_count=warning_count,
        pci_1161_compliant=compliant,
        findings=findings,
    )


def _compute_entry_hash(
    *,
    seq: int,
    recorded_at: str,
    event_type: str,
    target_url: str,
    payload_sha256: str,
    prev_hash: str,
    client: RustWorkerClient,
) -> str:
    canonical = f"{seq}|{recorded_at}|{event_type}|{target_url}|{payload_sha256}|{prev_hash}"
    return client.sha256_hex(canonical.encode("utf-8"))


class WormAuditVault:
    """SQLite WAL append-only SHA-256 hash-chained WORM audit vault for PCI DSS 11.6.1."""

    def __init__(self, db_path: str | Path, *, worker_client: RustWorkerClient | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._client = worker_client or get_worker_client()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS worm_audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_worm_update
                BEFORE UPDATE ON worm_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'WORM audit log is append-only: UPDATE forbidden');
                END;
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_worm_delete
                BEFORE DELETE ON worm_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'WORM audit log is append-only: DELETE forbidden');
                END;
                """
            )
            conn.commit()

    def append_event(
        self,
        event_type: str,
        target_url: str,
        payload: dict[str, Any],
        *,
        recorded_at: str | None = None,
    ) -> WormAuditEntry:
        """Append a new tamper-evident event to the hash-chained WORM vault."""
        ts = recorded_at or datetime.now(UTC).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        payload_sha256 = self._client.sha256_hex(payload_json.encode("utf-8"))

        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT seq, entry_hash FROM worm_audit_log ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            next_seq = (int(row[0]) + 1) if row is not None else 1
            prev_hash = str(row[1]) if row is not None else GENESIS_HASH
            entry_hash = _compute_entry_hash(
                seq=next_seq,
                recorded_at=ts,
                event_type=event_type,
                target_url=target_url,
                payload_sha256=payload_sha256,
                prev_hash=prev_hash,
                client=self._client,
            )
            conn.execute(
                """
                INSERT INTO worm_audit_log (
                    seq, recorded_at, event_type, target_url,
                    payload_sha256, prev_hash, entry_hash, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (next_seq, ts, event_type, target_url, payload_sha256, prev_hash, entry_hash, payload_json),
            )
            conn.commit()

        return WormAuditEntry(
            seq=next_seq,
            recorded_at=ts,
            event_type=event_type,
            target_url=target_url,
            payload_sha256=payload_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            payload=payload,
        )

    def verify_chain(self) -> WormVerificationResult:
        """Verify SHA-256 hash chain integrity across every record in the WORM vault."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT seq, recorded_at, event_type, target_url,
                       payload_sha256, prev_hash, entry_hash, payload_json
                FROM worm_audit_log
                ORDER BY seq ASC;
                """
            ).fetchall()

        if not rows:
            return WormVerificationResult(
                valid=True,
                total_entries=0,
                broken_seq=None,
                head_hash=GENESIS_HASH,
                reason="WORM vault is empty (genesis state).",
            )

        expected_prev = GENESIS_HASH
        expected_seq = 1
        head_hash = GENESIS_HASH

        for row in rows:
            seq, recorded_at, event_type, target_url, payload_sha256, prev_hash, entry_hash, payload_json = row
            if int(seq) != expected_seq:
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(rows),
                    broken_seq=int(seq),
                    head_hash=head_hash,
                    reason=f"Sequence gap detected: expected {expected_seq}, got {seq}.",
                )
            if str(prev_hash) != expected_prev:
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(rows),
                    broken_seq=int(seq),
                    head_hash=head_hash,
                    reason=f"Broken prev_hash link at seq={seq}.",
                )
            recomputed_payload_hash = self._client.sha256_hex(str(payload_json).encode("utf-8"))
            if recomputed_payload_hash != str(payload_sha256):
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(rows),
                    broken_seq=int(seq),
                    head_hash=head_hash,
                    reason=f"Payload SHA-256 mismatch at seq={seq}.",
                )
            recomputed_entry_hash = _compute_entry_hash(
                seq=int(seq),
                recorded_at=str(recorded_at),
                event_type=str(event_type),
                target_url=str(target_url),
                payload_sha256=str(payload_sha256),
                prev_hash=str(prev_hash),
                client=self._client,
            )
            if recomputed_entry_hash != str(entry_hash):
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(rows),
                    broken_seq=int(seq),
                    head_hash=head_hash,
                    reason=f"Entry hash mismatch at seq={seq}.",
                )
            expected_prev = str(entry_hash)
            head_hash = str(entry_hash)
            expected_seq += 1

        return WormVerificationResult(
            valid=True,
            total_entries=len(rows),
            broken_seq=None,
            head_hash=head_hash,
            reason="All WORM audit entries verified against SHA-256 hash chain.",
        )

    def export_events(self, limit: int | None = None) -> list[WormAuditEntry]:
        """Return chronological WORM audit entries."""
        query = (
            "SELECT seq, recorded_at, event_type, target_url, "
            "payload_sha256, prev_hash, entry_hash, payload_json "
            "FROM worm_audit_log ORDER BY seq ASC"
        )
        params: tuple[Any, ...] = ()
        if limit is not None:
            query += " LIMIT ?"
            params = (limit,)
        with closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            WormAuditEntry(
                seq=int(r[0]),
                recorded_at=str(r[1]),
                event_type=str(r[2]),
                target_url=str(r[3]),
                payload_sha256=str(r[4]),
                prev_hash=str(r[5]),
                entry_hash=str(r[6]),
                payload=json.loads(str(r[7])),
            )
            for r in rows
        ]


def generate_csp_header(
    *,
    report_endpoint_url: str,
    registry: ScriptInventoryRegistry | None = None,
    report_only: bool = False,
    endpoint_name: str = "pci-643-csp",
) -> dict[str, Any]:
    """Generate PCI DSS 4.0.1 ``Content-Security-Policy`` & ``Reporting-Endpoints`` for Cloudflare/Nginx."""
    script_sources: list[str] = ["'self'"]
    if registry is not None:
        for entry in registry.entries:
            if entry.allow_inline and entry.sri_sha384:
                token = f"'{entry.sri_sha384}'"
                if token not in script_sources:
                    script_sources.append(token)
            elif entry.src_pattern:
                src = entry.src_pattern.strip()
                if src.startswith("https://") or src.startswith("http://"):
                    parts = src.split("/", 3)
                    origin = "/".join(parts[:3])
                    if origin not in script_sources:
                        script_sources.append(origin)

    header_name = "Content-Security-Policy-Report-Only" if report_only else "Content-Security-Policy"
    csp_value = (
        f"default-src 'self'; "
        f"script-src {' '.join(script_sources)}; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"frame-ancestors 'none'; "
        f"report-to {endpoint_name}"
    )
    reporting_endpoints_value = f'{endpoint_name}="{report_endpoint_url}"'

    nginx_snippet = (
        f'add_header {header_name} "{csp_value}" always;\n'
        f"add_header Reporting-Endpoints '{reporting_endpoints_value}' always;\n"
        f'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\n'
        f'add_header X-Frame-Options "DENY" always;\n'
        f'add_header X-Content-Type-Options "nosniff" always;\n'
        f'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'
    )

    cloudflare_headers_snippet = (
        f"/*\n"
        f"  {header_name}: {csp_value}\n"
        f"  Reporting-Endpoints: {reporting_endpoints_value}\n"
        f"  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\n"
        f"  X-Frame-Options: DENY\n"
        f"  X-Content-Type-Options: nosniff\n"
        f"  Referrer-Policy: strict-origin-when-cross-origin"
    )

    return {
        "csp_header_name": header_name,
        "csp_header_value": csp_value,
        "reporting_endpoints_value": reporting_endpoints_value,
        "nginx_snippet": nginx_snippet,
        "cloudflare_headers_snippet": cloudflare_headers_snippet,
    }


def export_qsa_evidence_bundle(
    *,
    merchant_name: str,
    target_url: str,
    html_scan: HtmlScanReport | None = None,
    csp_ingest: CspIngestResult | None = None,
    header_diff: HeaderDiffReport | None = None,
    worm_verification: WormVerificationResult | None = None,
    registry: ScriptInventoryRegistry | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build QSA / SAQ A-EP Evidence Bundle in JSON + Markdown formats."""
    ts = generated_at or datetime.now(UTC).isoformat()

    checks: list[bool] = []
    if html_scan is not None:
        checks.append(html_scan.pci_643_compliant)
    if csp_ingest is not None:
        checks.append(csp_ingest.unauthorized_count == 0 and csp_ingest.registry_verified)
    if header_diff is not None:
        checks.append(header_diff.pci_1161_compliant)
    if worm_verification is not None:
        checks.append(worm_verification.valid)

    overall_compliant = bool(checks) and all(checks)

    md_lines = [
        "# PCI DSS 4.0.1 (6.4.3 & 11.6.1) QSA / SAQ A-EP Evidence Bundle",
        "",
        f"- **Merchant:** {merchant_name}",
        f"- **Target Payment Page:** {target_url}",
        f"- **Generated At:** {ts}",
        f"- **Overall Status:** {'COMPLIANT' if overall_compliant else 'NON-COMPLIANT'}",
        "",
    ]

    if html_scan is not None:
        md_lines.extend(
            [
                "## Plane B: Payment Page Script Inventory & SRI SHA-384 (PCI DSS 6.4.3)",
                f"- Total `<script>` tags: {html_scan.total_scripts}",
                f"- External scripts: {html_scan.external_scripts}",
                f"- Inline scripts: {html_scan.inline_scripts}",
                f"- Missing SRI `sha384`: {html_scan.missing_sri_count}",
                f"- Unauthorized scripts: {html_scan.unauthorized_count}",
                f"- Missing 1:1 business justifications: {html_scan.missing_justification_count}",
                f"- PCI 6.4.3 Compliant: {html_scan.pci_643_compliant}",
                "",
            ]
        )

    if csp_ingest is not None:
        md_lines.extend(
            [
                "## Plane A: Clientless CSP `report-to` Telemetry (PCI DSS 6.4.3 / 11.6.1)",
                f"- Total reports received: {csp_ingest.total_received}",
                f"- Unique deduplicated violations: {csp_ingest.unique_violations}",
                f"- Unauthorized violations: {csp_ingest.unauthorized_count}",
                f"- Registry signature verified: {csp_ingest.registry_verified}",
                "",
            ]
        )

    if header_diff is not None:
        md_lines.extend(
            [
                "## Plane C: HTTP Security-Header Drift Monitor (PCI DSS 11.6.1)",
                f"- Drift detected: {header_diff.drift_detected}",
                f"- Critical findings: {header_diff.critical_count}",
                f"- Warning findings: {header_diff.warning_count}",
                f"- PCI 11.6.1 Compliant: {header_diff.pci_1161_compliant}",
                "",
            ]
        )

    if worm_verification is not None:
        md_lines.extend(
            [
                "## WORM Audit Chain Integrity (SHA-256)",
                f"- Chain valid: {worm_verification.valid}",
                f"- Total WORM entries: {worm_verification.total_entries}",
                f"- Head SHA-256: `{worm_verification.head_hash}`",
                "",
            ]
        )

    if registry is not None:
        md_lines.append("## Signed Script Inventory & 1:1 Business Justifications")
        for entry in registry.entries:
            md_lines.append(
                f"- `{entry.script_id}` (`{entry.src_pattern or 'inline'}`) — {entry.business_justification}"
            )
        md_lines.append("")

    return {
        "schema": "pci-dss-4.0.1-qsa-bundle-v1",
        "merchant_name": merchant_name,
        "target_url": target_url,
        "generated_at": ts,
        "overall_compliant": overall_compliant,
        "html_scan": html_scan.to_dict() if html_scan is not None else None,
        "csp_ingest": csp_ingest.to_dict() if csp_ingest is not None else None,
        "header_diff": header_diff.to_dict() if header_diff is not None else None,
        "worm_verification": worm_verification.to_dict() if worm_verification is not None else None,
        "script_inventory": [e.to_dict() for e in registry.entries] if registry is not None else [],
        "markdown": "\n".join(md_lines),
    }
