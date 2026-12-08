"""Pure-Python deterministic fallback for Rust worker operations."""

from __future__ import annotations

import base64
import hashlib


def sha256_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha384_sri(data: bytes) -> str:
    """Compute Subresource Integrity (SRI) ``sha384-<base64>`` value."""
    digest = hashlib.sha384(data).digest()
    encoded = base64.b64encode(digest).decode("ascii")
    return f"sha384-{encoded}"


def fingerprint_csp_report(
    effective_directive: str,
    blocked_uri: str,
    document_uri: str,
    script_sample: str = "",
) -> str:
    """Compute deterministic SHA-256 fingerprint for a CSP violation report."""
    canonical = "\n".join(
        [
            effective_directive.strip().lower(),
            blocked_uri.strip(),
            document_uri.strip(),
            script_sample.strip(),
        ]
    )
    return sha256_hex(canonical.encode("utf-8"))
