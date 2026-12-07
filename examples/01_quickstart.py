"""Example 01: Quickstart — Plane B checkout HTML SRI SHA-384 scan & justification check."""

from __future__ import annotations

from pci_643_script_sentinel import (
    AuthorizedScriptEntry,
    ScriptInventoryRegistry,
    get_worker_client,
    scan_checkout_html,
)


def main() -> None:
    client = get_worker_client()
    stripe_js = b"/* Stripe.js v3 mock bundle */ window.Stripe = function() {};"
    stripe_sri = client.sha384_sri(stripe_js)

    registry = ScriptInventoryRegistry(
        entries=[
            AuthorizedScriptEntry(
                script_id="stripe-js-v3",
                src_pattern="https://js.stripe.com/v3/*",
                sri_sha384=stripe_sri,
                business_justification="Tokenized PCI SAQ A-EP payment card collection.",
                owner="payments-team",
                approved_at="2026-12-07T00:00:00Z",
            )
        ]
    )

    checkout_html = (
        "<!doctype html><html><head>"
        f'<script src="https://js.stripe.com/v3/stripe.js" integrity="{stripe_sri}" crossorigin="anonymous"></script>'
        "</head><body>Checkout Ready</body></html>"
    )

    report = scan_checkout_html(
        checkout_html,
        target_url="https://shop.example/checkout",
        registry=registry,
        external_script_contents={"https://js.stripe.com/v3/stripe.js": stripe_js},
    )
    print("Backend:", client.backend)
    print("Total scripts:", report.total_scripts)
    print("PCI 6.4.3 compliant:", report.pci_643_compliant)
    if not report.pci_643_compliant:
        raise RuntimeError("Expected checkout HTML to be PCI 6.4.3 compliant.")


if __name__ == "__main__":
    main()
