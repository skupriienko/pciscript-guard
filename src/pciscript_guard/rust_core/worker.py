"""Persistent ``--worker`` JSON-line stdio IPC client for Pure Safe Rust ``pci-643-worker``."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # noqa: S404  # nosec B404
import threading
from pathlib import Path
from typing import Any

from . import fallback

_WORKER_BINARY_NAMES = ("pci-643-worker", "pci-643-worker.exe")


def find_worker_binary(explicit_path: Path | None = None) -> Path | None:
    """Locate the compiled ``pci-643-worker`` binary if available."""
    if explicit_path is not None:
        resolved = explicit_path.resolve()
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved
        return None

    env_override = os.environ.get("PCI_643_WORKER_BIN", "").strip()
    if env_override:
        candidate = Path(env_override).resolve()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    repo_root = Path(__file__).resolve().parents[3]
    for profile in ("release", "debug"):
        for name in _WORKER_BINARY_NAMES:
            candidate = repo_root / "rust" / "target" / profile / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate

    for name in _WORKER_BINARY_NAMES:
        on_path = shutil.which(name)
        if on_path:
            return Path(on_path).resolve()

    return None


class RustWorkerClient:
    """Thread-safe persistent JSON-line stdio IPC client for ``pci-643-worker --worker``."""

    def __init__(self, binary_path: Path | None = None, *, prefer_rust: bool = True) -> None:
        self._binary_path = find_worker_binary(binary_path) if prefer_rust else None
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()

    @property
    def backend(self) -> str:
        """Return active backend identifier (``rust-worker`` or ``python-fallback``)."""
        return "rust-worker" if self._binary_path is not None else "python-fallback"

    @property
    def binary_path(self) -> Path | None:
        """Return resolved worker binary path when available."""
        return self._binary_path

    def _ensure_started(self) -> subprocess.Popen[str] | None:
        if self._binary_path is None:
            return None
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        self._proc = subprocess.Popen(  # noqa: S603  # nosec B603
            [str(self._binary_path), "--worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        return self._proc

    def _request(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            proc = self._ensure_started()
            if proc is None or proc.stdin is None or proc.stdout is None:
                return None
            try:
                proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                if not line:
                    self.close()
                    return None
                parsed = json.loads(line)
                if isinstance(parsed, dict) and parsed.get("ok") is True:
                    return parsed
                return None
            except (OSError, ValueError):
                self.close()
                return None

    def ping(self) -> dict[str, Any]:
        """Ping the worker process or report fallback mode."""
        resp = self._request({"op": "ping"})
        if resp is not None:
            return resp
        return {"ok": True, "worker": "python-fallback", "version": "1.0.1"}

    def sha256_hex(self, data: bytes) -> str:
        """Compute SHA-256 hex digest via Rust worker when UTF-8 safe, else Python fallback."""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return fallback.sha256_hex(data)
        resp = self._request({"op": "sha256_hex", "data": text})
        if resp is not None and isinstance(resp.get("sha256"), str):
            return str(resp["sha256"])
        return fallback.sha256_hex(data)

    def sha384_sri(self, data: bytes) -> str:
        """Compute SRI ``sha384-<base64>`` via Rust worker when UTF-8 safe, else Python fallback."""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return fallback.sha384_sri(data)
        resp = self._request({"op": "sha384_sri", "data": text})
        if resp is not None and isinstance(resp.get("sri"), str):
            return str(resp["sri"])
        return fallback.sha384_sri(data)

    def fingerprint_csp_report(
        self,
        effective_directive: str,
        blocked_uri: str,
        document_uri: str,
        script_sample: str = "",
    ) -> str:
        """Compute deterministic CSP violation fingerprint."""
        resp = self._request(
            {
                "op": "fingerprint_csp",
                "effective_directive": effective_directive,
                "blocked_uri": blocked_uri,
                "document_uri": document_uri,
                "script_sample": script_sample,
            }
        )
        if resp is not None and isinstance(resp.get("fingerprint"), str):
            return str(resp["fingerprint"])
        return fallback.fingerprint_csp_report(
            effective_directive, blocked_uri, document_uri, script_sample
        )

    def close(self) -> None:
        """Terminate persistent worker subprocess if running."""
        if self._proc is not None:
            proc = self._proc
            self._proc = None
            try:
                if proc.stdin is not None and not proc.stdin.closed:
                    proc.stdin.close()
                if proc.stdout is not None and not proc.stdout.closed:
                    proc.stdout.close()
                if proc.stderr is not None and not proc.stderr.closed:
                    proc.stderr.close()
                proc.terminate()
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                proc.wait(timeout=2)

    def __enter__(self) -> RustWorkerClient:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


_DEFAULT_CLIENT: RustWorkerClient | None = None
_DEFAULT_LOCK = threading.Lock()


def get_worker_client() -> RustWorkerClient:
    """Return process-wide singleton ``RustWorkerClient``."""
    global _DEFAULT_CLIENT
    with _DEFAULT_LOCK:
        if _DEFAULT_CLIENT is None:
            _DEFAULT_CLIENT = RustWorkerClient()
        return _DEFAULT_CLIENT
