"""Dual-contour Community Seed ($129/mo) license guard for pci-643-script-sentinel."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import asdict, dataclass
from typing import Any

DEFAULT_KEY_PREFIX = "pci643_live_"
ENV_LICENSE_KEY = "PCI_643_LICENSE_KEY"
ENV_ENFORCE_LICENSE = "PCI_643_ENFORCE_LICENSE"


@dataclass(slots=True)
class LicenseStatus:
    """Evaluated license status for the current execution environment."""

    tier: str
    valid: bool
    enforced: bool
    source: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize license status to a JSON-compatible dictionary."""
        return asdict(self)


def verify_signed_token(token: str, secret: str) -> bool:
    """Verify an HMAC-SHA256 signed commercial token in format ``<payload>.<hex_sig>``."""
    if "." not in token or not secret:
        return False
    payload, sig = token.rsplit(".", 1)
    if not payload or not sig:
        return False
    expected = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig.lower(), expected.lower())


def check_license(
    token: str | None = None,
    *,
    signing_secret: str | None = None,
    enforce: bool | None = None,
) -> LicenseStatus:
    """Evaluate whether Community Seed ($129/mo) commercial license enforcement is active and satisfied."""
    is_enforced = enforce if enforce is not None else (os.environ.get(ENV_ENFORCE_LICENSE, "0") == "1")
    candidate = token.strip() if token is not None else os.environ.get(ENV_LICENSE_KEY, "").strip()

    if not is_enforced:
        return LicenseStatus(
            tier="community_apache2",
            valid=True,
            enforced=False,
            source="open_core_default",
            reason="Apache-2.0 open-core tier active (free for internal non-commercial / evaluation use).",
        )

    if not candidate:
        return LicenseStatus(
            tier="commercial_seed_required",
            valid=False,
            enforced=True,
            source="missing_token",
            reason=f"Commercial Seed ($129/mo) enforcement active; set {ENV_LICENSE_KEY} or pass token.",
        )

    if signing_secret and verify_signed_token(candidate, signing_secret):
        return LicenseStatus(
            tier="commercial_seed_129",
            valid=True,
            enforced=True,
            source="hmac_signed_token",
            reason="Valid HMAC-signed Community Seed ($129/mo) commercial license token.",
        )

    if candidate.startswith(DEFAULT_KEY_PREFIX) and len(candidate) >= 24 and not signing_secret:
        return LicenseStatus(
            tier="commercial_seed_129",
            valid=True,
            enforced=True,
            source="env_key_format",
            reason="Community Seed ($129/mo) license key format accepted.",
        )

    return LicenseStatus(
        tier="commercial_seed_required",
        valid=False,
        enforced=True,
        source="invalid_token",
        reason="Provided license token failed verification.",
    )


def require_commercial_license(
    token: str | None = None,
    *,
    signing_secret: str | None = None,
    enforce: bool | None = None,
) -> LicenseStatus:
    """Verify commercial license and raise PermissionError if enforcement is active and invalid."""
    status = check_license(token=token, signing_secret=signing_secret, enforce=enforce)
    if not status.valid:
        raise PermissionError(status.reason)
    return status
