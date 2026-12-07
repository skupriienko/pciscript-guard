"""Command-line interface for pci-643-script-sentinel."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .license_guard import check_license
from .mcp_server import serve_stdio
from .plane_a_csp import ScriptInventoryRegistry, ingest_csp_reports
from .plane_b_sri import scan_checkout_html
from .plane_c_worm import (
    WormAuditVault,
    diff_security_headers,
    export_qsa_evidence_bundle,
    generate_csp_header,
)
from .rust_core import get_worker_client


def _load_json_file(path: str | None) -> Any:
    if path is None:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_registry(path: str | None) -> ScriptInventoryRegistry | None:
    if path is None:
        return None
    raw = _load_json_file(path)
    if not isinstance(raw, dict):
        raise ValueError("Registry file must contain a JSON object.")
    return ScriptInventoryRegistry.from_dict(raw)


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="pci-643-script-sentinel",
        description="Clientless PCI DSS 4.0.1 (6.4.3 & 11.6.1) Script, CSP report-to, SRI SHA-384 & WORM Sentinel",
    )
    parser.add_argument("--version", action="version", version="pci-643-script-sentinel 1.0.0")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan-html", help="Scan checkout HTML for scripts, SRI SHA-384 & 1:1 justifications.")
    p_scan.add_argument("--html-file", required=True, help="Path to checkout HTML file.")
    p_scan.add_argument("--target-url", default="https://checkout.example/pay")
    p_scan.add_argument("--registry", help="Optional path to ScriptInventoryRegistry JSON file.")
    p_scan.add_argument("--external-scripts", help="Optional JSON map of script URL to script text.")

    p_csp = sub.add_parser("ingest-csp-reports", help="Ingest W3C report-to or csp-report JSON payloads.")
    p_csp.add_argument("--reports-file", required=True, help="Path to CSP reports JSON file.")
    p_csp.add_argument("--registry", help="Optional path to ScriptInventoryRegistry JSON file.")
    p_csp.add_argument("--secret", help="Optional HMAC secret to verify signed registry.")
    p_csp.add_argument("--signature", help="Optional HMAC hex signature for registry.")

    p_diff = sub.add_parser("diff-headers", help="Detect PCI DSS 11.6.1 HTTP security-header drift.")
    p_diff.add_argument("--baseline", required=True, help="Path to baseline headers JSON file.")
    p_diff.add_argument("--observed", required=True, help="Path to observed headers JSON file.")
    p_diff.add_argument("--target-url", default="https://checkout.example/pay")

    p_append = sub.add_parser("append-worm", help="Append event to SQLite WAL SHA-256 WORM vault.")
    p_append.add_argument("--db", required=True, help="Path to SQLite WORM vault.")
    p_append.add_argument("--event-type", required=True)
    p_append.add_argument("--target-url", required=True)
    p_append.add_argument("--payload-file", required=True, help="Path to JSON payload file.")

    p_verify = sub.add_parser("verify-worm", help="Verify SHA-256 hash chain in SQLite WORM vault.")
    p_verify.add_argument("--db", required=True, help="Path to SQLite WORM vault.")

    p_qsa = sub.add_parser("export-qsa-bundle", help="Export QSA / SAQ A-EP Evidence Bundle (JSON + Markdown).")
    p_qsa.add_argument("--merchant", required=True)
    p_qsa.add_argument("--target-url", required=True)
    p_qsa.add_argument("--html-file", help="Optional checkout HTML file.")
    p_qsa.add_argument("--reports-file", help="Optional CSP reports JSON file.")
    p_qsa.add_argument("--registry", help="Optional ScriptInventoryRegistry JSON file.")
    p_qsa.add_argument("--baseline-headers", help="Optional baseline headers JSON file.")
    p_qsa.add_argument("--observed-headers", help="Optional observed headers JSON file.")
    p_qsa.add_argument("--db", help="Optional SQLite WORM vault path.")
    p_qsa.add_argument("--out-json", help="Optional output path for JSON bundle.")
    p_qsa.add_argument("--out-md", help="Optional output path for Markdown summary.")

    p_gen = sub.add_parser("generate-csp-header", help="Generate Cloudflare/Nginx CSP & Reporting-Endpoints snippets.")
    p_gen.add_argument("--endpoint-url", required=True)
    p_gen.add_argument("--registry", help="Optional ScriptInventoryRegistry JSON file.")
    p_gen.add_argument("--report-only", action="store_true")

    p_lic = sub.add_parser("verify-license", help="Check Community Seed ($129/mo) / Apache-2.0 license status.")
    p_lic.add_argument("--token", default=None)
    p_lic.add_argument("--secret", default=None)
    p_lic.add_argument("--enforce", action="store_true")

    p_bench = sub.add_parser("benchmark", help="Run deterministic Rust worker vs Python benchmark.")
    p_bench.add_argument("--iterations", type=int, default=100)

    sub.add_parser("mcp", help="Run MCP 2026-07-28 stdio JSON-RPC 2.0 server.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for pci-643-script-sentinel."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        return serve_stdio()

    if args.command == "scan-html":
        html = Path(args.html_file).read_text(encoding="utf-8")
        reg = _load_registry(args.registry)
        ext = _load_json_file(args.external_scripts) if args.external_scripts else None
        report = scan_checkout_html(
            html,
            target_url=args.target_url,
            registry=reg,
            external_script_contents=ext if isinstance(ext, dict) else None,
        )
        _print_json(report.to_dict())
        return 0 if report.pci_643_compliant else 1

    if args.command == "ingest-csp-reports":
        payload = Path(args.reports_file).read_text(encoding="utf-8")
        reg = _load_registry(args.registry)
        res = ingest_csp_reports(
            payload,
            registry=reg,
            registry_secret=args.secret,
            registry_signature=args.signature,
        )
        _print_json(res.to_dict())
        return 0 if res.unauthorized_count == 0 and res.registry_verified else 1

    if args.command == "diff-headers":
        base = _load_json_file(args.baseline)
        obs = _load_json_file(args.observed)
        if not isinstance(base, dict) or not isinstance(obs, dict):
            raise ValueError("Baseline and observed header files must be JSON objects.")
        diff = diff_security_headers(
            {str(k): str(v) for k, v in base.items()},
            {str(k): str(v) for k, v in obs.items()},
            target_url=args.target_url,
        )
        _print_json(diff.to_dict())
        return 0 if diff.pci_1161_compliant else 1

    if args.command == "append-worm":
        payload = _load_json_file(args.payload_file)
        if not isinstance(payload, dict):
            raise ValueError("Payload file must be a JSON object.")
        entry = WormAuditVault(args.db).append_event(args.event_type, args.target_url, payload)
        _print_json(entry.to_dict())
        return 0

    if args.command == "verify-worm":
        ver = WormAuditVault(args.db).verify_chain()
        _print_json(ver.to_dict())
        return 0 if ver.valid else 1

    if args.command == "export-qsa-bundle":
        reg = _load_registry(args.registry)
        html_scan = (
            scan_checkout_html(
                Path(args.html_file).read_text(encoding="utf-8"),
                target_url=args.target_url,
                registry=reg,
            )
            if args.html_file
            else None
        )
        csp_ingest = (
            ingest_csp_reports(Path(args.reports_file).read_text(encoding="utf-8"), registry=reg)
            if args.reports_file
            else None
        )
        header_diff = None
        if args.baseline_headers and args.observed_headers:
            base = _load_json_file(args.baseline_headers)
            obs = _load_json_file(args.observed_headers)
            if isinstance(base, dict) and isinstance(obs, dict):
                header_diff = diff_security_headers(
                    {str(k): str(v) for k, v in base.items()},
                    {str(k): str(v) for k, v in obs.items()},
                    target_url=args.target_url,
                )
        worm_ver = WormAuditVault(args.db).verify_chain() if args.db else None
        bundle = export_qsa_evidence_bundle(
            merchant_name=args.merchant,
            target_url=args.target_url,
            html_scan=html_scan,
            csp_ingest=csp_ingest,
            header_diff=header_diff,
            worm_verification=worm_ver,
            registry=reg,
        )
        if args.out_json:
            Path(args.out_json).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(str(bundle["markdown"]), encoding="utf-8")
        _print_json(bundle)
        return 0

    if args.command == "generate-csp-header":
        reg = _load_registry(args.registry)
        generated = generate_csp_header(
            report_endpoint_url=args.endpoint_url,
            registry=reg,
            report_only=bool(args.report_only),
        )
        _print_json(generated)
        return 0

    if args.command == "verify-license":
        status = check_license(
            token=args.token,
            signing_secret=args.secret,
            enforce=True if args.enforce else None,
        )
        _print_json(status.to_dict())
        return 0 if status.valid else 1

    if args.command == "benchmark":
        client = get_worker_client()
        sample = b"console.log('pci-643-benchmark-payload');" * 16
        iterations = max(1, int(args.iterations))
        start = time.perf_counter()
        last_sri = ""
        for _ in range(iterations):
            last_sri = client.sha384_sri(sample)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        _print_json(
            {
                "backend": client.backend,
                "iterations": iterations,
                "elapsed_ms": round(elapsed_ms, 3),
                "ops_per_sec": round(iterations / max(elapsed_ms / 1000.0, 1e-9), 1),
                "sample_sri": last_sri,
            }
        )
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
