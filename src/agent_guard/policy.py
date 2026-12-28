"""Fail-closed policy engine and HMAC-SHA256 HITL approval verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class RiskLevel(str, Enum):
    """Operational blast radius of a registered tool."""

    READ = "read"
    WRITE = "write"
    CRITICAL = "critical"


_RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.READ: 1,
    RiskLevel.WRITE: 2,
    RiskLevel.CRITICAL: 3,
}

MAX_NESTING_DEPTH = 10
MAX_APPROVAL_TTL_SECONDS = 3600


def check_payload_safety(value: Any, *, max_depth: int = MAX_NESTING_DEPTH, _depth: int = 0) -> tuple[bool, str]:
    """Reject deeply nested containers (recursion DoS) and non-finite floats (NaN/Infinity)."""
    if _depth > max_depth:
        return False, "arguments_too_deep"
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return False, "invalid_numeric_value"
        return True, "safe"
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, float) and (math.isnan(k) or math.isinf(k)):
                return False, "invalid_numeric_value"
            ok, reason = check_payload_safety(v, max_depth=max_depth, _depth=_depth + 1)
            if not ok:
                return False, reason
        return True, "safe"
    if isinstance(value, (list, tuple)):
        for item in value:
            ok, reason = check_payload_safety(item, max_depth=max_depth, _depth=_depth + 1)
            if not ok:
                return False, reason
        return True, "safe"
    return True, "safe"


def canonical_args_hash(arguments: dict[str, Any]) -> str:
    """Return a deterministic SHA-256 hex digest of canonical strict JSON arguments."""
    encoded = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class ArgRule:
    """Validation constraint for a single tool argument."""

    expected_type: type | tuple[type, ...]
    required: bool = True
    max_length: int | None = 4096
    allowed_values: frozenset[Any] | None = None
    pattern: str | None = None
    check_shell_metachars: bool = False
    check_path: bool = False
    check_url: bool = False


@dataclass(frozen=True)
class ToolSpec:
    """Definition and security contract for a registered MCP tool."""

    name: str
    risk: RiskLevel
    handler: Callable[..., Any]
    arg_rules: dict[str, ArgRule] = field(default_factory=dict)
    allow_extra_args: bool = False
    requires_hitl: bool = False
    allowed_roles: frozenset[str] = field(default_factory=lambda: frozenset({"default"}))
    forbidden_keys: frozenset[str] = field(
        default_factory=lambda: frozenset({"__proto__", "constructor", "prototype", "__class__"})
    )


@dataclass(frozen=True)
class AgentPolicy:
    """Least-privilege permissions granted to a specific agent identity."""

    agent_id: str
    role: str = "default"
    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    max_risk: RiskLevel = RiskLevel.READ
    max_payload_bytes: int = 16_384


@dataclass(frozen=True)
class Decision:
    """Result of policy evaluation prior to tool execution."""

    allowed: bool
    status: str  # "authorized" | "blocked" | "requires_approval"
    reason: str
    owasp_tags: tuple[str, ...] = ()
    atlas_tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApprovalToken:
    """Cryptographically signed, single-use Human-in-the-Loop approval token."""

    agent_id: str
    tool_name: str
    args_hash: str
    nonce: str
    expires_at: float
    approver: str
    signature: str


class ApprovalIssuer:
    """Issues and verifies HMAC-SHA256 HITL tokens with single-use anti-replay."""

    def __init__(self, secret_key: bytes, *, max_ttl_seconds: int = MAX_APPROVAL_TTL_SECONDS) -> None:
        if len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        if max_ttl_seconds <= 0:
            raise ValueError("max_ttl_seconds must be positive")
        self._secret_key = secret_key
        self._max_ttl_seconds = max_ttl_seconds
        self._used_nonces: dict[str, float] = {}
        self._lock = threading.Lock()

    def _sign_payload(
        self,
        agent_id: str,
        tool_name: str,
        args_hash: str,
        nonce: str,
        expires_at: float,
        approver: str,
    ) -> str:
        # Canonical JSON array eliminates delimiter-injection ambiguity.
        msg = json.dumps(
            [agent_id, tool_name, args_hash, nonce, f"{expires_at:.6f}", approver],
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        approver: str,
        ttl_seconds: int = 300,
        now: float | None = None,
    ) -> ApprovalToken:
        """Issue a signed approval bound to agent, tool, and canonical arguments."""
        if ttl_seconds <= 0 or ttl_seconds > self._max_ttl_seconds:
            raise ValueError(f"ttl_seconds must be in (0, {self._max_ttl_seconds}]")
        safe, reason = check_payload_safety(arguments)
        if not safe:
            raise ValueError(f"unsafe approval arguments: {reason}")
        current = time.time() if now is None else now
        expires_at = current + ttl_seconds
        nonce = secrets.token_hex(16)
        args_digest = canonical_args_hash(arguments)
        sig = self._sign_payload(agent_id, tool_name, args_digest, nonce, expires_at, approver)
        return ApprovalToken(
            agent_id=agent_id,
            tool_name=tool_name,
            args_hash=args_digest,
            nonce=nonce,
            expires_at=expires_at,
            approver=approver,
            signature=sig,
        )

    def verify_and_consume(
        self,
        token: ApprovalToken,
        *,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        now: float | None = None,
    ) -> tuple[bool, str]:
        """Verify token signature, scope, expiry, and nonce uniqueness (fail-closed)."""
        safe, reason = check_payload_safety(arguments)
        if not safe:
            return False, reason

        current = time.time() if now is None else now
        expected_args_hash = canonical_args_hash(arguments)

        expected_sig = self._sign_payload(
            token.agent_id,
            token.tool_name,
            token.args_hash,
            token.nonce,
            token.expires_at,
            token.approver,
        )
        if not hmac.compare_digest(expected_sig, token.signature):
            return False, "invalid_approval_signature"

        if not hmac.compare_digest(token.agent_id, agent_id):
            return False, "approval_agent_mismatch"

        if not hmac.compare_digest(token.tool_name, tool_name):
            return False, "approval_tool_mismatch"

        if not hmac.compare_digest(token.args_hash, expected_args_hash):
            return False, "approval_args_mismatch"

        if current > token.expires_at:
            return False, "approval_expired"

        with self._lock:
            expired = [k for k, exp in self._used_nonces.items() if current > exp]
            for k in expired:
                del self._used_nonces[k]

            if token.nonce in self._used_nonces:
                return False, "approval_nonce_replayed"

            self._used_nonces[token.nonce] = token.expires_at

        return True, "approval_verified"


def _matches_type(value: Any, expected_type: type | tuple[type, ...]) -> bool:
    # In Python, bool is a subclass of int; treat them strictly as distinct JSON types.
    if expected_type is int and isinstance(value, bool):
        return False
    if isinstance(expected_type, tuple) and int in expected_type and bool not in expected_type:
        if isinstance(value, bool):
            return False
    return isinstance(value, expected_type)


def validate_arguments(spec: ToolSpec, arguments: dict[str, Any]) -> tuple[bool, str]:
    """Validate MCP arguments strictly against the tool's schema rules."""
    if not isinstance(arguments, dict):
        return False, "arguments_must_be_object"

    safe, safety_reason = check_payload_safety(arguments)
    if not safe:
        return False, safety_reason

    for key in arguments:
        if not isinstance(key, str):
            return False, "argument_key_not_string"
        if key in spec.forbidden_keys:
            return False, f"forbidden_argument_key:{key}"
        # Zero-arg tools also fail-closed unless allow_extra_args=True.
        if not spec.allow_extra_args and key not in spec.arg_rules:
            return False, f"unexpected_argument:{key}"

    for arg_name, rule in spec.arg_rules.items():
        if arg_name not in arguments:
            if rule.required:
                return False, f"missing_required_argument:{arg_name}"
            continue

        value = arguments[arg_name]
        if not _matches_type(value, rule.expected_type):
            return False, f"invalid_argument_type:{arg_name}"

        if isinstance(value, str):
            if rule.max_length is not None and len(value) > rule.max_length:
                return False, f"argument_too_long:{arg_name}"
            if rule.pattern is not None and re.fullmatch(rule.pattern, value) is None:
                return False, f"argument_pattern_mismatch:{arg_name}"

        if rule.allowed_values is not None and value not in rule.allowed_values:
            return False, f"argument_not_allowlisted:{arg_name}"

    return True, "schema_valid"


def evaluate_policy(
    *,
    policy: AgentPolicy,
    spec: ToolSpec,
    arguments: dict[str, Any],
    approval_token: ApprovalToken | None = None,
    approval_issuer: ApprovalIssuer | None = None,
    now: float | None = None,
) -> Decision:
    """Evaluate least-privilege authorization, schema rules, and HITL controls."""
    safe, safety_reason = check_payload_safety(arguments)
    if not safe:
        return Decision(
            allowed=False,
            status="blocked",
            reason=safety_reason,
            owasp_tags=("LLM10",),
            atlas_tags=("AML.T0029",),
        )

    encoded_size = len(
        json.dumps(arguments, sort_keys=True, separators=(",", ":"), allow_nan=False, default=str).encode("utf-8")
    )
    if encoded_size > policy.max_payload_bytes:
        return Decision(
            allowed=False,
            status="blocked",
            reason="payload_too_large",
            owasp_tags=("LLM10",),
            atlas_tags=("AML.T0029",),
        )

    if spec.name not in policy.allowed_tools:
        return Decision(
            allowed=False,
            status="blocked",
            reason="tool_not_allowed_for_agent",
            owasp_tags=("LLM06",),
            atlas_tags=("AML.T0054",),
        )

    if policy.role not in spec.allowed_roles:
        return Decision(
            allowed=False,
            status="blocked",
            reason="role_not_authorized",
            owasp_tags=("LLM06",),
            atlas_tags=("AML.T0054",),
        )

    schema_ok, schema_reason = validate_arguments(spec, arguments)
    if not schema_ok:
        return Decision(
            allowed=False,
            status="blocked",
            reason=schema_reason,
            owasp_tags=("LLM05",),
        )

    if _RISK_ORDER[spec.risk] > _RISK_ORDER[policy.max_risk]:
        return Decision(
            allowed=False,
            status="blocked",
            reason="risk_level_exceeded",
            owasp_tags=("LLM06",),
            atlas_tags=("AML.T0054",),
        )

    if spec.requires_hitl or spec.risk == RiskLevel.CRITICAL:
        if approval_token is None:
            return Decision(
                allowed=False,
                status="requires_approval",
                reason="hitl_approval_required",
                owasp_tags=("LLM06",),
                atlas_tags=("AML.T0054",),
            )
        if approval_issuer is None:
            return Decision(
                allowed=False,
                status="blocked",
                reason="hitl_issuer_unconfigured",
                owasp_tags=("LLM06",),
            )
        token_ok, token_reason = approval_issuer.verify_and_consume(
            approval_token,
            agent_id=policy.agent_id,
            tool_name=spec.name,
            arguments=arguments,
            now=now,
        )
        if not token_ok:
            return Decision(
                allowed=False,
                status="blocked",
                reason=token_reason,
                owasp_tags=("LLM06",),
                atlas_tags=("AML.T0054",),
            )

    return Decision(allowed=True, status="authorized", reason="authorized")
