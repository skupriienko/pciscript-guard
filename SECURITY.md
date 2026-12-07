# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Security Architecture Guarantees

- **Zero Client-Side JS Injection:** `pci-643-script-sentinel` never injects third-party JavaScript into merchant checkout pages.
- **Pure Safe Rust Worker (`#![forbid(unsafe_code)]`):** `pci-643-worker` enforces `#![forbid(unsafe_code)]` with zero `unsafe`, zero `cdylib`, and zero `ctypes`.
- **Zero `shell=True` Execution:** All subprocess IPC uses explicit `list[str]` arguments with stdio JSON-lines.
- **4 MiB MCP Stdin Guard:** `pci-643-script-sentinel-mcp` rejects oversized JSON-RPC frames above `4 MiB`.
- **Append-Only SQLite WAL WORM Vault:** Protected by `BEFORE UPDATE` and `BEFORE DELETE` SQLite triggers and SHA-256 hash chaining.

## Reporting a Vulnerability

Please report security vulnerabilities via GitHub Security Advisories or by opening an issue at:
https://github.com/skupriienko/pci-643-script-sentinel/issues
