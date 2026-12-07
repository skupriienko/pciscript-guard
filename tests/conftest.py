"""Shared pytest fixtures for pci-643-script-sentinel."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from pci_643_script_sentinel import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    get_worker_client,
)


@pytest.fixture()
def sample_script_bytes() -> bytes:
    """Return deterministic mock checkout script bytes."""
    return b"window.CheckoutPay = function() { return true; };"


@pytest.fixture()
def sample_registry(sample_script_bytes: bytes) -> ScriptInventoryRegistry:
    """Return a sample ScriptInventoryRegistry with a valid SRI SHA-384 entry."""
    sri = get_worker_client().sha384_sri(sample_script_bytes)
    return ScriptInventoryRegistry(
        entries=[
            AuthorizedScriptEntry(
                script_id="stripe-v3",
                src_pattern="https://js.stripe.com/v3/*",
                sri_sha384=sri,
                business_justification="Tokenized card payment processor for PCI SAQ A-EP.",
                owner="payments-eng",
                approved_at="2026-12-07T00:00:00Z",
            )
        ]
    )


def make_dynamic_hmac_token(payload: str, secret: str) -> str:
    """Construct an HMAC-SHA256 test token dynamically."""
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"
