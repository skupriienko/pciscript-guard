"""MCP 2026-07-28 stdio JSON-RPC 2.0 server for pci-643-script-sentinel."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from .plane_a_csp import ScriptInventoryRegistry, ingest_csp_reports
from .plane_b_sri import scan_checkout_html
from .plane_c_worm import (
    WormAuditVault,
    diff_security_headers,
    export_qsa_evidence_bundle,
    generate_csp_header,
)

MCP_PROTOCOL_VERSION = "2026-07-28"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB stdio frame guard
SERVER_NAME = "pci-643-script-sentinel"
SERVER_VERSION = "1.0.0"

_TOOLS: list[dict[str, Any]] = [
    {
        "name": "pci643_scan_html",
        "description": (
            "Scan checkout HTML for <script> tags, SRI sha384 integrity, "
            "crossorigin, inline risks, and 1:1 justifications."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "html": {"type": "string", "description": "Checkout HTML document content."},
                "target_url": {"type": "string", "default": "https://checkout.example/pay"},
                "registry": {"type": "object", "description": "Optional ScriptInventoryRegistry object."},
                "external_scripts": {
                    "type": "object",
                    "description": "Optional map of script src URL to script text content.",
                },
            },
            "required": ["html"],
        },
    },
    {
        "name": "pci643_ingest_csp_reports",
        "description": (
            "Ingest and deduplicate W3C application/reports+json (report-to) "
            "or application/csp-report payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "reports": {"description": "JSON array or object of CSP reports."},
                "registry": {"type": "object", "description": "Optional ScriptInventoryRegistry object."},
                "registry_secret": {"type": "string"},
                "registry_signature": {"type": "string"},
            },
            "required": ["reports"],
        },
    },
    {
        "name": "pci643_diff_headers",
        "description": "Detect PCI DSS 11.6.1 drift across payment-page HTTP security headers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_headers": {"type": "object"},
                "observed_headers": {"type": "object"},
                "target_url": {"type": "string", "default": "https://checkout.example/pay"},
            },
            "required": ["baseline_headers", "observed_headers"],
        },
    },
    {
        "name": "pci643_append_worm",
        "description": "Append an immutable SHA-256 hash-chained event to the SQLite WAL WORM audit vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string"},
                "event_type": {"type": "string"},
                "target_url": {"type": "string"},
                "payload": {"type": "object"},
            },
            "required": ["db_path", "event_type", "target_url", "payload"],
        },
    },
    {
        "name": "pci643_verify_worm",
        "description": "Verify SHA-256 hash-chain integrity of a SQLite WAL WORM audit vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string"},
            },
            "required": ["db_path"],
        },
    },
    {
        "name": "pci643_export_qsa_bundle",
        "description": (
            "Export a QSA / SAQ A-EP Evidence Bundle (JSON + Markdown) "
            "from HTML scan, CSP ingest, header diff, and WORM vault."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "merchant_name": {"type": "string"},
                "target_url": {"type": "string"},
                "html": {"type": "string"},
                "registry": {"type": "object"},
                "baseline_headers": {"type": "object"},
                "observed_headers": {"type": "object"},
                "db_path": {"type": "string"},
            },
            "required": ["merchant_name", "target_url"],
        },
    },
    {
        "name": "pci643_generate_csp_header",
        "description": (
            "Generate PCI DSS 4.0.1 Content-Security-Policy and "
            "Reporting-Endpoints snippets for Cloudflare and Nginx."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "report_endpoint_url": {"type": "string"},
                "registry": {"type": "object"},
                "report_only": {"type": "boolean", "default": False},
            },
            "required": ["report_endpoint_url"],
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
        "isError": is_error,
    }


def _parse_registry(raw: Any) -> ScriptInventoryRegistry | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("'registry' must be a JSON object.")
    return ScriptInventoryRegistry.from_dict(raw)


def _dispatch_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "pci643_scan_html":
            html = arguments.get("html")
            if not isinstance(html, str):
                return _tool_text_result({"error": "'html' must be a string."}, is_error=True)
            target_url = str(arguments.get("target_url", "https://checkout.example/pay"))
            registry = _parse_registry(arguments.get("registry"))
            ext_raw = arguments.get("external_scripts")
            ext_map: dict[str, bytes | str] | None = None
            if isinstance(ext_raw, dict):
                ext_map = {str(k): str(v) for k, v in ext_raw.items()}
            report = scan_checkout_html(
                html,
                target_url=target_url,
                registry=registry,
                external_script_contents=ext_map,
            )
            return _tool_text_result(report.to_dict(), is_error=not report.pci_643_compliant)

        if name == "pci643_ingest_csp_reports":
            reports = arguments.get("reports")
            if not isinstance(reports, (dict, list, str)):
                return _tool_text_result({"error": "'reports' must be JSON object, array, or string."}, is_error=True)
            registry = _parse_registry(arguments.get("registry"))
            secret = arguments.get("registry_secret")
            sig = arguments.get("registry_signature")
            res = ingest_csp_reports(
                reports,
                registry=registry,
                registry_secret=str(secret) if isinstance(secret, str) else None,
                registry_signature=str(sig) if isinstance(sig, str) else None,
            )
            return _tool_text_result(res.to_dict())

        if name == "pci643_diff_headers":
            base = arguments.get("baseline_headers")
            obs = arguments.get("observed_headers")
            if not isinstance(base, dict) or not isinstance(obs, dict):
                return _tool_text_result(
                    {"error": "'baseline_headers' and 'observed_headers' must be objects."},
                    is_error=True,
                )
            diff = diff_security_headers(
                {str(k): str(v) for k, v in base.items()},
                {str(k): str(v) for k, v in obs.items()},
                target_url=str(arguments.get("target_url", "https://checkout.example/pay")),
            )
            return _tool_text_result(diff.to_dict(), is_error=not diff.pci_1161_compliant)

        if name == "pci643_append_worm":
            target_url = str(arguments.get("target_url", "https://checkout.example/pay"))
            db_path = arguments.get("db_path")
            event_type = arguments.get("event_type")
            payload = arguments.get("payload")
            if (
                not isinstance(db_path, str)
                or not isinstance(event_type, str)
                or not isinstance(payload, dict)
            ):
                return _tool_text_result({"error": "Invalid WORM append arguments."}, is_error=True)
            vault = WormAuditVault(db_path)
            entry = vault.append_event(event_type, target_url, payload)
            return _tool_text_result(entry.to_dict())

        if name == "pci643_verify_worm":
            db_path = arguments.get("db_path")
            if not isinstance(db_path, str):
                return _tool_text_result({"error": "'db_path' must be a string."}, is_error=True)
            vault = WormAuditVault(db_path)
            ver = vault.verify_chain()
            return _tool_text_result(ver.to_dict(), is_error=not ver.valid)

        if name == "pci643_export_qsa_bundle":
            merchant_name = arguments.get("merchant_name")
            qsa_target_url = arguments.get("target_url")
            if not isinstance(merchant_name, str) or not isinstance(qsa_target_url, str):
                return _tool_text_result(
                    {"error": "'merchant_name' and 'target_url' must be strings."}, is_error=True
                )
            registry = _parse_registry(arguments.get("registry"))
            html_scan = (
                scan_checkout_html(str(arguments["html"]), target_url=qsa_target_url, registry=registry)
                if isinstance(arguments.get("html"), str)
                else None
            )
            header_diff = None
            if isinstance(arguments.get("baseline_headers"), dict) and isinstance(
                arguments.get("observed_headers"), dict
            ):
                header_diff = diff_security_headers(
                    {str(k): str(v) for k, v in arguments["baseline_headers"].items()},
                    {str(k): str(v) for k, v in arguments["observed_headers"].items()},
                    target_url=qsa_target_url,
                )
            worm_ver = (
                WormAuditVault(str(arguments["db_path"])).verify_chain()
                if isinstance(arguments.get("db_path"), str)
                else None
            )
            bundle = export_qsa_evidence_bundle(
                merchant_name=merchant_name,
                target_url=qsa_target_url,
                html_scan=html_scan,
                header_diff=header_diff,
                worm_verification=worm_ver,
                registry=registry,
            )
            return _tool_text_result(bundle)

        if name == "pci643_generate_csp_header":
            endpoint = arguments.get("report_endpoint_url")
            if not isinstance(endpoint, str) or not endpoint.strip():
                return _tool_text_result({"error": "'report_endpoint_url' must be a non-empty string."}, is_error=True)
            registry = _parse_registry(arguments.get("registry"))
            report_only = bool(arguments.get("report_only", False))
            generated = generate_csp_header(
                report_endpoint_url=endpoint,
                registry=registry,
                report_only=report_only,
            )
            return _tool_text_result(generated)

        return _tool_text_result({"error": f"Unknown tool: {name}"}, is_error=True)
    except (OSError, ValueError) as exc:
        return _tool_text_result({"error": str(exc)}, is_error=True)


def handle_jsonrpc(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request dict and return response dict (or None for notifications)."""
    req_id = request.get("id")
    method = request.get("method")
    if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: expected jsonrpc='2.0' and string method.")

    params = request.get("params")
    if params is None:
        params_dict: dict[str, Any] = {}
    elif isinstance(params, dict):
        params_dict = params
    else:
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object.")

    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": _TOOLS})

    if method == "tools/call":
        tool_name = params_dict.get("name")
        arguments = params_dict.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tools/call params: expected 'name' and 'arguments' object.")
        if tool_name not in {t["name"] for t in _TOOLS}:
            return _jsonrpc_error(req_id, -32601, f"Tool not found: {tool_name}")
        return _jsonrpc_result(req_id, _dispatch_tool(tool_name, arguments))

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def handle_raw_line(raw_line: bytes) -> bytes | None:
    """Process a single raw UTF-8 JSON-RPC line with strict 4 MiB guard."""
    if len(raw_line) > MAX_MESSAGE_BYTES:
        err = _jsonrpc_error(None, -32600, f"Message exceeds maximum allowed size of {MAX_MESSAGE_BYTES} bytes.")
        return (json.dumps(err) + "\n").encode("utf-8")

    stripped = raw_line.strip()
    if not stripped:
        return None

    try:
        parsed = json.loads(stripped.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
        return (json.dumps(err) + "\n").encode("utf-8")

    if not isinstance(parsed, dict):
        err = _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")
        return (json.dumps(err) + "\n").encode("utf-8")

    resp = handle_jsonrpc(parsed)
    if resp is None:
        return None
    return (json.dumps(resp) + "\n").encode("utf-8")


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run the MCP stdio JSON-RPC 2.0 loop until EOF."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer

    while True:
        raw_line = in_stream.readline(MAX_MESSAGE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_MESSAGE_BYTES and not raw_line.endswith(b"\n"):
            while True:
                chunk = in_stream.read(65536)
                if not chunk or b"\n" in chunk:
                    break
        response_bytes = handle_raw_line(raw_line)
        if response_bytes is not None:
            out_stream.write(response_bytes)
            out_stream.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for pci-643-script-sentinel-mcp."""
    _ = argv
    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
