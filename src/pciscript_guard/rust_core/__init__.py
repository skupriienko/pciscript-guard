"""Pure Safe Rust ``--worker`` IPC bridge and deterministic Python fallback."""

from __future__ import annotations

from .fallback import fingerprint_csp_report, sha256_hex, sha384_sri
from .worker import RustWorkerClient, find_worker_binary, get_worker_client

__all__ = [
    "RustWorkerClient",
    "find_worker_binary",
    "fingerprint_csp_report",
    "get_worker_client",
    "sha256_hex",
    "sha384_sri",
]
