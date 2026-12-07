"""Plane A (PCI DSS 6.4.3 / 11.6.1): Clientless W3C CSP report-to & csp-report ingestor."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

from .models import AuthorizedScriptEntry, CspIngestResult, CspViolationReport
from .rust_core import RustWorkerClient, get_worker_client


@dataclass(slots=True)
class ScriptInventoryRegistry:
    """Signed Script Inventory & 1:1 Business Justification Registry (PCI DSS 6.4.3)."""

    entries: list[AuthorizedScriptEntry] = field(default_factory=list)

    def canonical_payload(self) -> bytes:
        """Return deterministic canonical JSON bytes for HMAC-SHA256 signing."""
        sorted_entries = sorted(
            (e.to_dict() for e in self.entries),
            key=lambda item: (str(item.get("script_id", "")), str(item.get("src_pattern", ""))),
        )
        return json.dumps(sorted_entries, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, secret: str) -> str:
        """Compute HMAC-SHA256 hex signature over the canonical script registry."""
        if not secret:
            raise ValueError("Signing secret must not be empty.")
        return hmac.new(secret.encode("utf-8"), self.canonical_payload(), hashlib.sha256).hexdigest()

    def verify_signature(self, secret: str, signature: str) -> bool:
        """Verify HMAC-SHA256 signature over the canonical script registry."""
        if not secret or not signature:
            return False
        expected = self.sign(secret)
        return hmac.compare_digest(signature.strip().lower(), expected.lower())

    def match_script(self, *, src: str = "", sha384: str = "") -> AuthorizedScriptEntry | None:
        """Find matching authorized script entry by SRI SHA-384 hash or URL pattern."""
        clean_src = src.strip()
        clean_hash = sha384.strip()
        for entry in self.entries:
            if clean_hash and entry.sri_sha384 and entry.sri_sha384.strip() == clean_hash:
                return entry
            if clean_src and entry.src_pattern:
                pattern = entry.src_pattern.strip()
                if clean_src == pattern or fnmatch.fnmatch(clean_src, pattern):
                    return entry
        return None

    def match_inline_hash(self, sha384: str) -> AuthorizedScriptEntry | None:
        """Match an inline script by its SHA-384 SRI hash."""
        clean_hash = sha384.strip()
        if not clean_hash:
            return None
        for entry in self.entries:
            if entry.allow_inline and entry.sri_sha384 and entry.sri_sha384.strip() == clean_hash:
                return entry
        return None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScriptInventoryRegistry:
        """Deserialize registry from a JSON-compatible dict."""
        raw_entries = data.get("entries", [])
        if not isinstance(raw_entries, list):
            raise ValueError("Registry 'entries' must be a list.")
        parsed: list[AuthorizedScriptEntry] = []
        for item in raw_entries:
            if not isinstance(item, dict):
                raise ValueError("Each registry entry must be an object.")
            parsed.append(
                AuthorizedScriptEntry(
                    script_id=str(item.get("script_id", "")),
                    src_pattern=str(item.get("src_pattern", "")),
                    sri_sha384=str(item.get("sri_sha384", "")),
                    business_justification=str(item.get("business_justification", "")),
                    owner=str(item.get("owner", "")),
                    approved_at=str(item.get("approved_at", "")),
                    allow_inline=bool(item.get("allow_inline", False)),
                )
            )
        return cls(entries=parsed)


def _as_str(val: Any) -> str:
    return str(val).strip() if val is not None else ""


def _as_opt_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def _normalize_single_report(item: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Return ``(report_format, normalized_fields)`` or None if not a CSP report."""
    # W3C Reporting API (`application/reports+json`)
    if "body" in item and isinstance(item["body"], dict):
        rtype = _as_str(item.get("type")).lower()
        if rtype and rtype not in {"csp-violation", "csp"}:
            return None
        body = item["body"]
        doc_uri = _as_str(body.get("documentURL") or item.get("url"))
        blocked_uri = _as_str(body.get("blockedURL"))
        effective = _as_str(body.get("effectiveDirective") or body.get("violatedDirective"))
        violated = _as_str(body.get("violatedDirective") or effective)
        disposition = _as_str(body.get("disposition") or "enforce").lower()
        return (
            "report-to",
            {
                "document_uri": doc_uri,
                "blocked_uri": blocked_uri,
                "effective_directive": effective,
                "violated_directive": violated,
                "disposition": disposition,
                "source_file": _as_str(body.get("sourceFile")),
                "line_number": _as_opt_int(body.get("lineNumber")),
                "script_sample": _as_str(body.get("sample")),
            },
        )

    # Legacy `application/csp-report`
    if "csp-report" in item and isinstance(item["csp-report"], dict):
        body = item["csp-report"]
        effective = _as_str(body.get("effective-directive") or body.get("violated-directive"))
        violated = _as_str(body.get("violated-directive") or effective)
        return (
            "csp-report",
            {
                "document_uri": _as_str(body.get("document-uri")),
                "blocked_uri": _as_str(body.get("blocked-uri")),
                "effective_directive": effective,
                "violated_directive": violated,
                "disposition": _as_str(body.get("disposition") or "enforce").lower(),
                "source_file": _as_str(body.get("source-file")),
                "line_number": _as_opt_int(body.get("line-number")),
                "script_sample": _as_str(body.get("script-sample")),
            },
        )

    # Flat normalized dict
    if "blocked_uri" in item or "blocked-uri" in item or "blockedURL" in item:
        effective = _as_str(
            item.get("effective_directive")
            or item.get("effective-directive")
            or item.get("effectiveDirective")
            or item.get("violated_directive")
        )
        violated = _as_str(item.get("violated_directive") or item.get("violated-directive") or effective)
        return (
            "csp-report",
            {
                "document_uri": _as_str(
                    item.get("document_uri") or item.get("document-uri") or item.get("documentURL")
                ),
                "blocked_uri": _as_str(
                    item.get("blocked_uri") or item.get("blocked-uri") or item.get("blockedURL")
                ),
                "effective_directive": effective,
                "violated_directive": violated,
                "disposition": _as_str(item.get("disposition") or "enforce").lower(),
                "source_file": _as_str(item.get("source_file") or item.get("source-file") or item.get("sourceFile")),
                "line_number": _as_opt_int(item.get("line_number") or item.get("line-number")),
                "script_sample": _as_str(item.get("script_sample") or item.get("script-sample") or item.get("sample")),
            },
        )

    return None


def ingest_csp_reports(
    raw_payload: str | bytes | dict[str, Any] | list[Any],
    *,
    registry: ScriptInventoryRegistry | None = None,
    registry_secret: str | None = None,
    registry_signature: str | None = None,
    worker_client: RustWorkerClient | None = None,
) -> CspIngestResult:
    """Ingest, deduplicate, and match W3C ``report-to`` / ``csp-report`` payloads."""
    if isinstance(raw_payload, bytes):
        parsed: Any = json.loads(raw_payload.decode("utf-8"))
    elif isinstance(raw_payload, str):
        parsed = json.loads(raw_payload)
    else:
        parsed = raw_payload

    items: list[Any]
    if isinstance(parsed, list):
        items = parsed
    elif isinstance(parsed, dict):
        items = [parsed]
    else:
        raise ValueError("CSP report payload must be a JSON object or array.")

    registry_verified = True
    if registry is not None and registry_secret is not None:
        registry_verified = bool(
            registry_signature and registry.verify_signature(registry_secret, registry_signature)
        )

    client = worker_client or get_worker_client()
    dedup_map: dict[str, CspViolationReport] = {}
    total_received = 0

    for item in items:
        if not isinstance(item, dict):
            continue
        normalized = _normalize_single_report(item)
        if normalized is None:
            continue
        report_format, fields = normalized
        total_received += 1

        fp = client.fingerprint_csp_report(
            fields["effective_directive"],
            fields["blocked_uri"],
            fields["document_uri"],
            fields["script_sample"],
        )

        if fp in dedup_map:
            dedup_map[fp].occurrence_count += 1
            continue

        matched_entry = (
            registry.match_script(src=fields["blocked_uri"])
            if (registry is not None and registry_verified)
            else None
        )
        is_authorized = matched_entry is not None and bool(matched_entry.business_justification.strip())

        dedup_map[fp] = CspViolationReport(
            fingerprint=fp,
            report_format=report_format,
            document_uri=fields["document_uri"],
            blocked_uri=fields["blocked_uri"],
            effective_directive=fields["effective_directive"],
            violated_directive=fields["violated_directive"],
            disposition=fields["disposition"],
            source_file=fields["source_file"],
            line_number=fields["line_number"],
            script_sample=fields["script_sample"],
            authorized=is_authorized,
            matched_script_id=matched_entry.script_id if matched_entry is not None else None,
            occurrence_count=1,
        )

    reports = list(dedup_map.values())
    authorized_count = sum(1 for r in reports if r.authorized)
    unauthorized_count = len(reports) - authorized_count

    return CspIngestResult(
        total_received=total_received,
        unique_violations=len(reports),
        deduplicated_count=total_received - len(reports),
        unauthorized_count=unauthorized_count,
        authorized_count=authorized_count,
        registry_verified=registry_verified,
        reports=reports,
    )
