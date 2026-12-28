"""Deterministic threat, injection, SSRF, path-traversal, and DLP scanner."""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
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

_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[/\\]")
_SENSITIVE_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[/\\])(?:etc|proc|sys|root)(?:[/\\]|$)", re.IGNORECASE),
    re.compile(r"[/\\]var[/\\]run[/\\]secrets(?:[/\\]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])\.(?:ssh|aws|kube)(?:[/\\]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])\.env(?:\.[a-z0-9_-]+)?$", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])(?:id_rsa|id_ed25519)(?:\.pub)?$", re.IGNORECASE),
    re.compile(r"\.(?:pem|key)$", re.IGNORECASE),
)

_SHELL_META_PATTERN = re.compile(r"(?:;|\|\||&&|`|\$\(|\|\s*[a-zA-Z_]|>\s*/|\r|\n)")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("openai_or_generic_sk", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("xai_api_key", re.compile(r"\bxai-[A-Za-z0-9_\-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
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
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_OBFUSCATED_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)
_MAX_DECODE_PASSES = 5


def _strip_format_chars(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _normalize_text(text: str) -> str:
    """Apply NFKC normalization and strip invisible Unicode format chars (anti-evasion)."""
    return _strip_format_chars(unicodedata.normalize("NFKC", text))


def _iter_strings(obj: Any, path: str = "$"):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield f"{path}.<key:{k[:24]}>", k
            yield from _iter_strings(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            yield from _iter_strings(item, f"{path}[{idx}]")


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _check_ssrf(url_str: str, location: str, *, resolve_dns: bool = False) -> Finding | None:
    normalized = _normalize_text(url_str).strip()
    parsed = urlparse(normalized)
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

    if parsed.username or parsed.password:
        return Finding(
            category="ssrf_userinfo_blocked",
            severity="high",
            location=location,
            detail="Embedded userinfo credentials in URL are blocked",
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

    # Detect integer/hex/octal/short obfuscated IPv4 literals (e.g., 2130706433, 0x7f000001, 127.1).
    if _OBFUSCATED_IPV4_RE.fullmatch(host):
        try:
            strict_v4 = ipaddress.IPv4Address(host)
        except ValueError:
            return Finding(
                category="ssrf_obfuscated_ip",
                severity="critical",
                location=location,
                detail=f"Blocked obfuscated IPv4 literal: {host}",
                owasp_tag="LLM06",
                atlas_tag="AML.T0054",
            )
        if _is_blocked_ip(strict_v4):
            return Finding(
                category="ssrf_private_ip",
                severity="critical",
                location=location,
                detail=f"Blocked non-routable/metadata IP target: {strict_v4}",
                owasp_tag="LLM06",
                atlas_tag="AML.T0054",
            )
        return None

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if _is_blocked_ip(ip):
            return Finding(
                category="ssrf_private_ip",
                severity="critical",
                location=location,
                detail=f"Blocked non-routable/metadata IP target: {ip}",
                owasp_tag="LLM06",
                atlas_tag="AML.T0054",
            )
        return None

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError as exc:
            return Finding(
                category="ssrf_dns_resolution_failed",
                severity="high",
                location=location,
                detail=f"Fail-closed DNS resolution error for {host}: {exc}",
                owasp_tag="LLM06",
                atlas_tag="AML.T0054",
            )
        for info in infos:
            addr_str = info[4][0]
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError:
                continue
            if _is_blocked_ip(resolved_ip):
                return Finding(
                    category="ssrf_private_ip",
                    severity="critical",
                    location=location,
                    detail=f"Hostname {host} resolved to blocked IP: {resolved_ip}",
                    owasp_tag="LLM06",
                    atlas_tag="AML.T0054",
                )

    return None


def _scan_prompt_injection(text: str, location: str, indirect: bool = False) -> list[Finding]:
    normalized = _normalize_text(text)
    found: list[Finding] = []
    category = "indirect_prompt_injection" if indirect else "prompt_injection"
    atlas_tag = "AML.T0051.001" if indirect else "AML.T0051.000"
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(normalized):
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
    decoded = _normalize_text(value)
    for _ in range(_MAX_DECODE_PASSES):
        nxt = _normalize_text(unquote(decoded))
        if nxt == decoded:
            break
        decoded = nxt
    else:
        # Still changing after max passes -> reject multi-layer encoding evasion.
        if _normalize_text(unquote(decoded)) != decoded:
            return Finding(
                category="path_traversal",
                severity="critical",
                location=location,
                detail="Over-encoded path argument rejected",
                owasp_tag="LLM05",
                atlas_tag="AML.T0054",
            )

    if "\x00" in decoded:
        return Finding(
            category="path_traversal",
            severity="critical",
            location=location,
            detail="Null byte detected in path argument",
            owasp_tag="LLM05",
            atlas_tag="AML.T0054",
        )

    if _WINDOWS_DRIVE_RE.match(decoded) or decoded.startswith("//") or decoded.startswith("\\\\"):
        return Finding(
            category="path_traversal",
            severity="critical",
            location=location,
            detail="Absolute Windows drive or UNC path blocked",
            owasp_tag="LLM05",
            atlas_tag="AML.T0054",
        )

    segments = re.split(r"[/\\]+", decoded)
    if ".." in segments:
        return Finding(
            category="path_traversal",
            severity="critical",
            location=location,
            detail="Parent directory traversal segment detected",
            owasp_tag="LLM05",
            atlas_tag="AML.T0054",
        )

    for pattern in _SENSITIVE_PATH_PATTERNS:
        if pattern.search(decoded):
            return Finding(
                category="path_traversal",
                severity="critical",
                location=location,
                detail="Sensitive system or credential path detected",
                owasp_tag="LLM05",
                atlas_tag="AML.T0054",
            )
    return None


def scan_input_arguments(
    spec: ToolSpec,
    arguments: dict[str, Any],
    *,
    resolve_dns: bool = False,
) -> ScanResult:
    """Scan all tool input arguments before execution (fail-closed on any finding)."""
    findings: list[Finding] = []

    for loc, text in _iter_strings(arguments):
        findings.extend(_scan_prompt_injection(text, loc, indirect=False))
        normalized = _normalize_text(text)
        for secret_name, pattern in _SECRET_PATTERNS:
            if pattern.search(normalized):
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
            url_finding = _check_ssrf(val, loc, resolve_dns=resolve_dns)
            if url_finding is not None:
                findings.append(url_finding)
        if rule.check_shell_metachars and _SHELL_META_PATTERN.search(_normalize_text(val)):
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
    normalized = _normalize_text(text)
    target = normalized if normalized != text else text
    redacted = target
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
    return (redacted if count > 0 else text), count


def _redact_recursive(obj: Any, location: str, findings: list[Finding]) -> tuple[Any, int]:
    if isinstance(obj, str):
        for f in _scan_prompt_injection(obj, location, indirect=True):
            findings.append(f)
        return _redact_string(obj, location, findings)
    if isinstance(obj, dict):
        total = 0
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            new_k = k
            if isinstance(k, str):
                for f in _scan_prompt_injection(k, f"{location}.<key>", indirect=True):
                    findings.append(f)
                new_k, kc = _redact_string(k, f"{location}.<key>", findings)
                total += kc
            new_v, vc = _redact_recursive(v, f"{location}.{new_k}", findings)
            out[new_k] = new_v
            total += vc
        return out, total
    if isinstance(obj, list):
        total = 0
        out_list = []
        for idx, item in enumerate(obj):
            new_item, c = _redact_recursive(item, f"{location}[{idx}]", findings)
            out_list.append(new_item)
            total += c
        return out_list, total
    if isinstance(obj, tuple):
        total = 0
        out_items = []
        for idx, item in enumerate(obj):
            new_item, c = _redact_recursive(item, f"{location}[{idx}]", findings)
            out_items.append(new_item)
            total += c
        return tuple(out_items), total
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
