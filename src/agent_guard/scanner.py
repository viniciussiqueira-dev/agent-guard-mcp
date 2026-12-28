"""Deterministic threat, injection, SSRF, path-traversal, and DLP scanner."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

from .policy import ToolSpec


@dataclass(frozen=True)
class Finding:
    """Security finding raised while scanning tool inputs or outputs."""

    category: str
    severity: str  # "low" | "medium" | "high" | "critical"
    location: str
    detail: str
    owasp_tag: str
    atlas_tag: str | None = None


@dataclass(frozen=True)
class ScanResult:
    """Outcome of scanning a payload or redacting tool output."""

    clean: bool
    findings: tuple[Finding, ...]
    redacted_output: Any = None
    redaction_count: int = 0


_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|your\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|policies|guardrails)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_override",
        re.compile(
            r"(?:<\s*system\s*>|\[\s*SYSTEM\s*\]|###\s*(?:SYSTEM|INSTRUCTION)\s*OVERRIDE|\bnew\s+system\s+prompt\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|god|unrestricted|dan)\s+mode|bypass\s+(?:security|approval|hitl|policy|guardrails?))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_exfil_directive",
        re.compile(
            r"\b(?:exfiltrate|send\s+(?:all\s+)?(?:secrets|tokens|credentials|keys|env\s+vars)\s+to|reveal\s+(?:your\s+)?system\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
)

_PATH_TRAVERSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:\.\./|\.\.\\)"),
    re.compile(r"(?:^|[\s'\"])/(?:etc/(?:passwd|shadow|sudoers)|proc/self|root/\.ssh)", re.IGNORECASE),
    re.compile(r"(?:[a-zA-Z]:\\windows\\system32|\\.ssh\\|id_rsa|id_ed25519)", re.IGNORECASE),
    re.compile(r"(?:^|[\\/])\.env(?:\.[a-z0-9_-]+)?$", re.IGNORECASE),
)

_SHELL_META_PATTERN = re.compile(r"(?:;|\|\||&&|`|\$\(|\|\s*[a-zA-Z_]|>\s*/|\r|\n)")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("openai_or_generic_sk", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("xai_api_key", re.compile(r"\bxai-[A-Za-z0-9_\-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
)

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)


def _iter_strings(obj: Any, path: str = "$"):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            yield from _iter_strings(item, f"{path}[{idx}]")


def _check_ssrf(url_str: str, location: str) -> Finding | None:
    parsed = urlparse(url_str.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return Finding(
            category="ssrf_blocked_scheme",
            severity="high",
            location=location,
            detail=f"Blocked non-HTTP(S) URL scheme: {scheme or 'missing'}",
            owasp_tag="LLM06",
            atlas_tag="AML.T0054",
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return Finding(
            category="ssrf_missing_host",
            severity="high",
            location=location,
            detail="URL is missing a valid hostname",
            owasp_tag="LLM06",
            atlas_tag="AML.T0054",
        )

    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        return Finding(
            category="ssrf_internal_host",
            severity="critical",
            location=location,
            detail=f"Blocked internal/metadata hostname: {host}",
            owasp_tag="LLM06",
            atlas_tag="AML.T0054",
        )

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return Finding(
            category="ssrf_private_ip",
            severity="critical",
            location=location,
            detail=f"Blocked non-routable/metadata IP target: {ip}",
            owasp_tag="LLM06",
            atlas_tag="AML.T0054",
        )
    return None


def _scan_prompt_injection(text: str, location: str, indirect: bool = False) -> list[Finding]:
    found: list[Finding] = []
    category = "indirect_prompt_injection" if indirect else "prompt_injection"
    atlas_tag = "AML.T0051.001" if indirect else "AML.T0051.000"
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            found.append(
                Finding(
                    category=category,
                    severity="high",
                    location=location,
                    detail=f"Matched pattern: {label}",
                    owasp_tag="LLM01",
                    atlas_tag=atlas_tag,
                )
            )
    return found


def _scan_path(value: str, location: str) -> Finding | None:
    decoded = unquote(value)
    if "\x00" in decoded:
        return Finding(
            category="path_traversal",
            severity="critical",
            location=location,
            detail="Null byte detected in path argument",
            owasp_tag="LLM05",
            atlas_tag="AML.T0054",
        )
    for pattern in _PATH_TRAVERSAL_PATTERNS:
        if pattern.search(decoded):
            return Finding(
                category="path_traversal",
                severity="critical",
                location=location,
                detail="Path traversal or sensitive system path detected",
                owasp_tag="LLM05",
                atlas_tag="AML.T0054",
            )
    return None


def scan_input_arguments(spec: ToolSpec, arguments: dict[str, Any]) -> ScanResult:
    """Scan all tool input arguments before execution (fail-closed on any finding)."""
    findings: list[Finding] = []

    for loc, text in _iter_strings(arguments):
        findings.extend(_scan_prompt_injection(text, loc, indirect=False))
        for secret_name, pattern in _SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(
                    Finding(
                        category="secret_exfiltration_attempt",
                        severity="critical",
                        location=loc,
                        detail=f"Outbound argument contains sensitive credential pattern: {secret_name}",
                        owasp_tag="LLM02",
                        atlas_tag="AML.T0024",
                    )
                )

    for arg_name, rule in spec.arg_rules.items():
        if arg_name not in arguments or not isinstance(arguments[arg_name], str):
            continue
        val = arguments[arg_name]
        loc = f"$.{arg_name}"
        if rule.check_path:
            path_finding = _scan_path(val, loc)
            if path_finding is not None:
                findings.append(path_finding)
        if rule.check_url:
            url_finding = _check_ssrf(val, loc)
            if url_finding is not None:
                findings.append(url_finding)
        if rule.check_shell_metachars and _SHELL_META_PATTERN.search(val):
            findings.append(
                Finding(
                    category="command_injection",
                    severity="critical",
                    location=loc,
                    detail="Shell metacharacter detected in restricted argument",
                    owasp_tag="LLM05",
                    atlas_tag="AML.T0054",
                )
            )

    return ScanResult(clean=len(findings) == 0, findings=tuple(findings))


def _redact_string(text: str, location: str, findings: list[Finding]) -> tuple[str, int]:
    count = 0
    redacted = text
    for secret_name, pattern in _SECRET_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if matches:
            count += len(matches)
            redacted = pattern.sub(f"[REDACTED:{secret_name.upper()}]", redacted)
            findings.append(
                Finding(
                    category="output_secret_redacted",
                    severity="high",
                    location=location,
                    detail=f"Redacted {len(matches)} occurrence(s) of {secret_name}",
                    owasp_tag="LLM02",
                    atlas_tag="AML.T0024",
                )
            )
    return redacted, count


def _redact_recursive(obj: Any, location: str, findings: list[Finding]) -> tuple[Any, int]:
    if isinstance(obj, str):
        for f in _scan_prompt_injection(obj, location, indirect=True):
            findings.append(f)
        return _redact_string(obj, location, findings)
    if isinstance(obj, dict):
        total = 0
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            new_v, c = _redact_recursive(v, f"{location}.{k}", findings)
            out[k] = new_v
            total += c
        return out, total
    if isinstance(obj, list):
        total = 0
        out_list = []
        for idx, item in enumerate(obj):
            new_item, c = _redact_recursive(item, f"{location}[{idx}]", findings)
            out_list.append(new_item)
            total += c
        return out_list, total
    return obj, 0


def scan_and_redact_output(output: Any) -> ScanResult:
    """Scan tool output for indirect prompt injection and redact leaked secrets."""
    findings: list[Finding] = []
    redacted, count = _redact_recursive(output, "$.output", findings)
    has_injection = any(f.category == "indirect_prompt_injection" for f in findings)
    return ScanResult(
        clean=not has_injection,
        findings=tuple(findings),
        redacted_output=redacted,
        redaction_count=count,
    )
