"""Integration tests for CLI, MCP 2026-07-28 stdio server, and Rust --worker IPC."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

from pciscript_guard import RustWorkerClient, cli, mcp_server
from pciscript_guard.rust_core import fallback


def test_rust_worker_ipc_matches_python_fallback() -> None:
    with RustWorkerClient() as client:
        ping = client.ping()
        assert ping["ok"] is True
        sample = b"console.log('pci-643-ipc-check');"
        assert client.sha256_hex(sample) == fallback.sha256_hex(sample)
        assert client.sha384_sri(sample) == fallback.sha384_sri(sample)
        assert client.fingerprint_csp_report(
            "script-src", "https://evil.example/x.js", "https://shop.example/pay", ""
        ) == fallback.fingerprint_csp_report("script-src", "https://evil.example/x.js", "https://shop.example/pay", "")


def test_cli_end_to_end(tmp_path: Path, capsys: object) -> None:
    html_file = tmp_path / "checkout.html"
    html_file.write_text("<script>console.log(1)</script>", encoding="utf-8")
    rc_scan = cli.main(["scan-html", "--html-file", str(html_file)])
    assert rc_scan == 1

    db_file = tmp_path / "worm.db"
    payload_file = tmp_path / "event.json"
    payload_file.write_text(json.dumps({"status": "ok"}), encoding="utf-8")
    assert (
        cli.main(
            [
                "append-worm",
                "--db",
                str(db_file),
                "--event-type",
                "scan",
                "--target-url",
                "https://shop.example/pay",
                "--payload-file",
                str(payload_file),
            ]
        )
        == 0
    )
    assert cli.main(["verify-worm", "--db", str(db_file)]) == 0
    assert cli.main(["generate-csp-header", "--endpoint-url", "https://sentinel.example/csp"]) == 0
    assert cli.main(["verify-license"]) == 0
    assert cli.main(["benchmark", "--iterations", "10"]) == 0
    _ = capsys


def test_mcp_stdio_protocol_and_tools(tmp_path: Path) -> None:
    db_path = str(tmp_path / "mcp_worm.db")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pci643_generate_csp_header",
                "arguments": {"report_endpoint_url": "https://sentinel.example/csp"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pci643_append_worm",
                "arguments": {
                    "db_path": db_path,
                    "event_type": "mcp_test",
                    "target_url": "https://shop.example/pay",
                    "payload": {"check": "passed"},
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pci643_verify_worm",
                "arguments": {"db_path": db_path},
            },
        },
    ]
    stdin_buf = BytesIO("".join(json.dumps(r) + "\n" for r in requests).encode("utf-8"))
    stdout_buf = BytesIO()
    assert mcp_server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf) == 0

    lines = [json.loads(line) for line in stdout_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
    assert len(lines) == 5
    assert lines[0]["result"]["protocolVersion"] == "2026-07-28"
    assert len(lines[1]["result"]["tools"]) == 7
    assert lines[2]["result"]["isError"] is False
    assert lines[4]["result"]["isError"] is False
