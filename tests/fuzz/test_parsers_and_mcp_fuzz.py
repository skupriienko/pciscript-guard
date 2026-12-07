"""Fuzz tests for HTML parser, CSP report ingestor, and MCP 4 MiB frame guard."""

from __future__ import annotations

import json

from pci_643_script_sentinel import mcp_server, scan_checkout_html
from pci_643_script_sentinel.plane_a_csp import ingest_csp_reports


def test_fuzz_malformed_html_never_crashes() -> None:
    malformed_samples = [
        "",
        "<script",
        "<script src='unclosed.js>",
        "<<<script>>>alert(1)</script",
        "<div onclick='a()' onmouseover=b()><script src=\"//cdn.example/x.js\"></script></div>",
        "\x00\xff<script>/* null bytes */</script>",
    ]
    for html in malformed_samples:
        report = scan_checkout_html(html)
        assert isinstance(report.to_dict(), dict)


def test_fuzz_mcp_oversized_frame_rejected() -> None:
    oversized = b"{" + (b"a" * (mcp_server.MAX_MESSAGE_BYTES + 10)) + b"}"
    resp_bytes = mcp_server.handle_raw_line(oversized)
    assert resp_bytes is not None
    resp = json.loads(resp_bytes.decode("utf-8"))
    assert resp["error"]["code"] == -32600


def test_fuzz_mcp_invalid_json_and_non_dict() -> None:
    for raw in (b"{not-json", b"[1,2,3]", b"\xff\xfe"):
        resp_bytes = mcp_server.handle_raw_line(raw)
        assert resp_bytes is not None
        resp = json.loads(resp_bytes.decode("utf-8"))
        assert "error" in resp


def test_fuzz_csp_ignores_non_csp_and_non_dict_entries() -> None:
    res = ingest_csp_reports(["not-a-dict", 123, {"type": "deprecation", "body": {}}])
    assert res.total_received == 0
    assert res.unique_violations == 0
