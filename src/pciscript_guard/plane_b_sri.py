"""Plane B (PCI DSS 6.4.3): Checkout HTML <script> extractor & SRI SHA-384 verifier."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any

from .models import ExtractedScript, HtmlScanReport
from .plane_a_csp import ScriptInventoryRegistry
from .rust_core import RustWorkerClient, get_worker_client

_DYNAMIC_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval(", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("new Function(", re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE)),
    ("document.write(", re.compile(r"\bdocument\.write(?:ln)?\s*\(", re.IGNORECASE)),
    ("setTimeout(string)", re.compile(r"\bsetTimeout\s*\(\s*['\"]", re.IGNORECASE)),
    ("setInterval(string)", re.compile(r"\bsetInterval\s*\(\s*['\"]", re.IGNORECASE)),
)

_EXECUTABLE_SCRIPT_TYPES = frozenset(
    {
        "",
        "text/javascript",
        "application/javascript",
        "application/ecmascript",
        "text/ecmascript",
        "module",
    }
)


class _CheckoutScriptParser(HTMLParser):
    """Deterministic HTML parser extracting ``<script>`` tags and inline event handlers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[dict[str, Any]] = []
        self.inline_event_attrs: list[str] = []
        self._in_script = False
        self._current_attrs: dict[str, str] = {}
        self._current_body: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map: dict[str, str] = {}
        for name, value in attrs:
            lname = name.lower()
            val = "" if value is None else value
            attr_map[lname] = val
            if lname.startswith("on") and len(lname) > 2:
                self.inline_event_attrs.append(f"<{tag_lower} {lname}>")
            elif lname in {"href", "action", "formaction"} and val.strip().lower().startswith("javascript:"):
                self.inline_event_attrs.append(f"<{tag_lower} {lname}=javascript:>")

        if tag_lower == "script":
            self._in_script = True
            self._current_attrs = attr_map
            self._current_body = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_body.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append(
                {
                    "attrs": self._current_attrs,
                    "body": "".join(self._current_body),
                }
            )
            self._in_script = False
            self._current_attrs = {}
            self._current_body = []


def _extract_sha384_tokens(integrity: str) -> list[str]:
    return [tok for tok in integrity.strip().split() if tok.startswith("sha384-")]


def scan_checkout_html(
    html_content: str,
    *,
    target_url: str = "https://checkout.example/pay",
    registry: ScriptInventoryRegistry | None = None,
    external_script_contents: dict[str, bytes | str] | None = None,
    worker_client: RustWorkerClient | None = None,
) -> HtmlScanReport:
    """Scan checkout HTML for ``<script>`` tags, SRI SHA-384, ``crossorigin``, and 1:1 justifications."""
    parser = _CheckoutScriptParser()
    parser.feed(html_content)
    parser.close()

    client = worker_client or get_worker_client()
    ext_map = external_script_contents or {}

    extracted: list[ExtractedScript] = []
    report_findings: list[str] = []

    external_count = 0
    inline_count = 0
    missing_sri_count = 0
    invalid_sri_count = 0
    missing_crossorigin_count = 0
    unauthorized_count = 0
    missing_justification_count = 0
    inline_risk_count = len(parser.inline_event_attrs)

    if parser.inline_event_attrs:
        report_findings.append(
            f"Detected {len(parser.inline_event_attrs)} inline DOM event handler(s): "
            + ", ".join(sorted(set(parser.inline_event_attrs)))
        )

    for idx, raw in enumerate(parser.scripts):
        attrs: dict[str, str] = raw["attrs"]
        body: str = raw["body"]
        src = attrs.get("src", "").strip()
        is_inline = src == ""
        integrity = attrs.get("integrity", "").strip()
        has_crossorigin_attr = "crossorigin" in attrs
        crossorigin = attrs.get("crossorigin", "").strip() if has_crossorigin_attr else ""
        nonce = attrs.get("nonce", "").strip()
        script_type = attrs.get("type", "").strip().lower()
        script_findings: list[str] = []

        if script_type and script_type not in _EXECUTABLE_SCRIPT_TYPES:
            # Non-executable data blocks (e.g., application/ld+json) are recorded but not flagged for SRI.
            extracted.append(
                ExtractedScript(
                    tag_index=idx,
                    src=src,
                    is_inline=is_inline,
                    integrity=integrity,
                    crossorigin=crossorigin,
                    nonce=nonce,
                    script_type=script_type,
                    computed_sha384="",
                    sri_valid=None,
                    authorized=True,
                    matched_script_id="non-executable-data-block",
                    justification_present=True,
                    inline_event_handlers=[],
                    dynamic_exec_patterns=[],
                    findings=[],
                )
            )
            continue

        dynamic_patterns = [
            label for label, pattern in _DYNAMIC_EXEC_PATTERNS if pattern.search(body)
        ]

        computed_sha384 = ""
        sri_valid: bool | None = None
        authorized = False
        matched_script_id: str | None = None
        justification_present = False

        if not is_inline:
            external_count += 1
            sha384_tokens = _extract_sha384_tokens(integrity)
            if not sha384_tokens:
                missing_sri_count += 1
                sri_valid = False
                script_findings.append(f"External script '{src}' missing SRI sha384 integrity attribute.")

            if not has_crossorigin_attr:
                missing_crossorigin_count += 1
                script_findings.append(f"External script '{src}' missing crossorigin attribute for SRI.")

            if src in ext_map:
                raw_val = ext_map[src]
                raw_bytes = raw_val if isinstance(raw_val, bytes) else raw_val.encode("utf-8")
                computed_sha384 = client.sha384_sri(raw_bytes)
                if sha384_tokens:
                    if computed_sha384 in sha384_tokens:
                        sri_valid = True
                    else:
                        sri_valid = False
                        invalid_sri_count += 1
                        script_findings.append(
                            f"External script '{src}' SRI mismatch: expected {computed_sha384}, got {integrity}."
                        )
            elif sha384_tokens:
                sri_valid = True

            if registry is not None:
                sri_lookup = computed_sha384 or (sha384_tokens[0] if sha384_tokens else "")
                entry = registry.match_script(src=src, sha384=sri_lookup)
                if entry is not None:
                    matched_script_id = entry.script_id
                    justification_present = bool(entry.business_justification.strip())
                    if not justification_present:
                        missing_justification_count += 1
                        script_findings.append(
                            f"Authorized script '{entry.script_id}' lacks 1:1 PCI 6.4.3 business justification."
                        )
                    authorized = justification_present
                else:
                    unauthorized_count += 1
                    script_findings.append(f"External script '{src}' is not in the signed Script Inventory Registry.")
            else:
                unauthorized_count += 1
                script_findings.append(f"External script '{src}' has no Script Inventory Registry verification.")
        else:
            inline_count += 1
            if body.strip():
                computed_sha384 = client.sha384_sri(body.encode("utf-8"))
            if dynamic_patterns:
                inline_risk_count += len(dynamic_patterns)
                script_findings.append(
                    f"Inline script #{idx} uses dynamic execution pattern(s): {', '.join(dynamic_patterns)}."
                )
            if registry is not None and computed_sha384:
                entry = registry.match_inline_hash(computed_sha384)
                if entry is not None:
                    matched_script_id = entry.script_id
                    justification_present = bool(entry.business_justification.strip())
                    if not justification_present:
                        missing_justification_count += 1
                        script_findings.append(
                            f"Inline script '{entry.script_id}' lacks 1:1 PCI 6.4.3 business justification."
                        )
                    authorized = justification_present and not dynamic_patterns
                else:
                    unauthorized_count += 1
                    script_findings.append(f"Inline script #{idx} ({computed_sha384}) is not authorized in registry.")
            else:
                unauthorized_count += 1
                script_findings.append(f"Inline script #{idx} is unverified without signed registry hash.")

        report_findings.extend(script_findings)
        extracted.append(
            ExtractedScript(
                tag_index=idx,
                src=src,
                is_inline=is_inline,
                integrity=integrity,
                crossorigin=crossorigin,
                nonce=nonce,
                script_type=script_type,
                computed_sha384=computed_sha384,
                sri_valid=sri_valid,
                authorized=authorized,
                matched_script_id=matched_script_id,
                justification_present=justification_present,
                inline_event_handlers=[],
                dynamic_exec_patterns=dynamic_patterns,
                findings=script_findings,
            )
        )

    compliant = (
        missing_sri_count == 0
        and invalid_sri_count == 0
        and missing_crossorigin_count == 0
        and unauthorized_count == 0
        and missing_justification_count == 0
        and inline_risk_count == 0
    )

    return HtmlScanReport(
        target_url=target_url,
        total_scripts=len(extracted),
        external_scripts=external_count,
        inline_scripts=inline_count,
        missing_sri_count=missing_sri_count,
        invalid_sri_count=invalid_sri_count,
        missing_crossorigin_count=missing_crossorigin_count,
        unauthorized_count=unauthorized_count,
        missing_justification_count=missing_justification_count,
        inline_risk_count=inline_risk_count,
        pci_643_compliant=compliant,
        inline_event_attributes=list(parser.inline_event_attrs),
        findings=report_findings,
        scripts=extracted,
    )
