"""Fail-closed MCP Tool Firewall orchestrating policy, scanning, execution, stdio framing, and audit."""

from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass
from typing import Any, TextIO

from .audit import AuditLogger
from .policy import (
    AgentPolicy,
    ApprovalIssuer,
    ApprovalToken,
    ToolSpec,
    canonical_args_hash,
    check_payload_safety,
    evaluate_policy,
)
from .scanner import Finding, scan_and_redact_output, scan_input_arguments


@dataclass(frozen=True)
class FirewallResult:
    """Structured result returned for every intercepted MCP tool call."""

    status: str  # "executed" | "blocked" | "requires_approval" | "error"
    reason: str
    output: Any = None
    redactions: int = 0
    findings: tuple[Finding, ...] = ()
    owasp_tags: tuple[str, ...] = ()
    atlas_tags: tuple[str, ...] = ()
    latency_ms: float = 0.0
    audit_hash: str = ""


class MCPToolFirewall:
    """Intercepts, scans, authorizes, executes, redacts, and audits MCP tool calls."""

    def __init__(
        self,
        *,
        tools: dict[str, ToolSpec],
        policies: dict[str, AgentPolicy],
        approval_issuer: ApprovalIssuer | None = None,
        audit_logger: AuditLogger | None = None,
        block_indirect_injection: bool = True,
        resolve_dns: bool = False,
    ) -> None:
        self._tools = dict(tools)
        self._policies = dict(policies)
        self._approval_issuer = approval_issuer
        self._audit = audit_logger if audit_logger is not None else AuditLogger()
        self._block_indirect_injection = block_indirect_injection
        self._resolve_dns = resolve_dns

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit

    def _finalize(
        self,
        *,
        start_ns: int,
        agent_id: str,
        tool_name: str,
        status: str,
        reason: str,
        args_digest: str,
        output: Any = None,
        redactions: int = 0,
        findings: tuple[Finding, ...] = (),
        owasp_tags: tuple[str, ...] = (),
        atlas_tags: tuple[str, ...] = (),
    ) -> FirewallResult:
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        rec = self._audit.append(
            agent_id=agent_id,
            tool_name=tool_name,
            decision=status,
            reason=reason,
            args_digest=args_digest,
            owasp_tags=owasp_tags,
            atlas_tags=atlas_tags,
            redaction_count=redactions,
            latency_ms=latency_ms,
        )
        return FirewallResult(
            status=status,
            reason=reason,
            output=output,
            redactions=redactions,
            findings=findings,
            owasp_tags=owasp_tags,
            atlas_tags=atlas_tags,
            latency_ms=round(latency_ms, 4),
            audit_hash=str(rec["event_hash"]),
        )

    def invoke(
        self,
        *,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        approval_token: ApprovalToken | None = None,
        now: float | None = None,
    ) -> FirewallResult:
        """Execute a single fail-closed MCP tool invocation."""
        start_ns = time.perf_counter_ns()
        args = {} if arguments is None else arguments
        if not isinstance(args, dict):
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=str(tool_name),
                status="blocked",
                reason="arguments_must_be_object",
                args_digest=canonical_args_hash({"_raw_type": type(args).__name__}),
                owasp_tags=("LLM05",),
            )

        # 0. Structural safety check BEFORE hashing/scanning (blocks deep nesting & NaN/Inf DoS).
        safe, safety_reason = check_payload_safety(args)
        if not safe:
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=str(tool_name),
                status="blocked",
                reason=safety_reason,
                args_digest=canonical_args_hash({"_safety_reject": safety_reason}),
                owasp_tags=("LLM10",),
                atlas_tags=("AML.T0029",),
            )

        args_digest = canonical_args_hash(args)

        policy = self._policies.get(agent_id)
        if policy is None:
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=str(tool_name),
                status="blocked",
                reason="unknown_agent",
                args_digest=args_digest,
                owasp_tags=("LLM06",),
                atlas_tags=("AML.T0054",),
            )

        spec = self._tools.get(tool_name)
        if spec is None:
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=str(tool_name),
                status="blocked",
                reason="unknown_tool",
                args_digest=args_digest,
                owasp_tags=("LLM06",),
                atlas_tags=("AML.T0054",),
            )

        # 1. Pre-execution deterministic threat & DLP scan on inputs.
        input_scan = scan_input_arguments(spec, args, resolve_dns=self._resolve_dns)
        if not input_scan.clean:
            primary = input_scan.findings[0]
            owasp_tags = tuple(dict.fromkeys(f.owasp_tag for f in input_scan.findings))
            atlas_tags = tuple(
                dict.fromkeys(f.atlas_tag for f in input_scan.findings if f.atlas_tag)
            )
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=tool_name,
                status="blocked",
                reason=primary.category,
                args_digest=args_digest,
                findings=input_scan.findings,
                owasp_tags=owasp_tags,
                atlas_tags=atlas_tags,
            )

        # 2. Least-privilege policy, strict schema, and HITL verification.
        decision = evaluate_policy(
            policy=policy,
            spec=spec,
            arguments=args,
            approval_token=approval_token,
            approval_issuer=self._approval_issuer,
            now=now,
        )
        if not decision.allowed:
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=tool_name,
                status=decision.status,
                reason=decision.reason,
                args_digest=args_digest,
                owasp_tags=decision.owasp_tags,
                atlas_tags=decision.atlas_tags,
            )

        # 3. Execute handler cleanly and capture unexpected exceptions (fail-closed).
        try:
            raw_output = spec.handler(**args)
        except Exception as exc:
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=tool_name,
                status="error",
                reason=f"tool_execution_error:{type(exc).__name__}",
                args_digest=args_digest,
                owasp_tags=("LLM05",),
            )

        # 4. Post-execution indirect prompt injection defense + secret redaction.
        output_scan = scan_and_redact_output(raw_output)
        owasp_tags = tuple(dict.fromkeys(f.owasp_tag for f in output_scan.findings))
        atlas_tags = tuple(
            dict.fromkeys(f.atlas_tag for f in output_scan.findings if f.atlas_tag)
        )
        if not output_scan.clean and self._block_indirect_injection:
            return self._finalize(
                start_ns=start_ns,
                agent_id=agent_id,
                tool_name=tool_name,
                status="blocked",
                reason="indirect_prompt_injection",
                args_digest=args_digest,
                redactions=output_scan.redaction_count,
                findings=output_scan.findings,
                owasp_tags=owasp_tags,
                atlas_tags=atlas_tags,
            )

        return self._finalize(
            start_ns=start_ns,
            agent_id=agent_id,
            tool_name=tool_name,
            status="executed",
            reason="authorized",
            args_digest=args_digest,
            output=output_scan.redacted_output,
            redactions=output_scan.redaction_count,
            findings=output_scan.findings,
            owasp_tags=owasp_tags,
            atlas_tags=atlas_tags,
        )

    def handle_jsonrpc(
        self,
        *,
        agent_id: str,
        request: dict[str, Any],
        approval_token: ApprovalToken | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Handle an MCP JSON-RPC 2.0 `tools/call` payload."""
        req_id = request.get("id")
        if request.get("method") != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": "unsupported_mcp_method"},
            }
        params = request.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "invalid_mcp_params"},
            }

        res = self.invoke(
            agent_id=agent_id,
            tool_name=params["name"],
            arguments=params.get("arguments", {}),
            approval_token=approval_token,
            now=now,
        )
        if res.status == "executed":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "content": res.output,
                    "security": {
                        "status": res.status,
                        "reason": res.reason,
                        "redactions": res.redactions,
                        "audit_hash": res.audit_hash,
                    },
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32001 if res.status == "requires_approval" else -32003,
                "message": res.reason,
                "data": {
                    "status": res.status,
                    "owasp_tags": list(res.owasp_tags),
                    "atlas_tags": list(res.atlas_tags),
                    "audit_hash": res.audit_hash,
                },
            },
        }

    def handle_jsonrpc_line(
        self,
        *,
        agent_id: str,
        raw_line: str,
        approval_token: ApprovalToken | None = None,
        now: float | None = None,
    ) -> str:
        """Parse one newline-delimited JSON-RPC 2.0 line fail-closed and return serialized response."""
        try:
            payload = json.loads(raw_line)
        except (ValueError, TypeError):
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse_error"},
            }
            return json.dumps(resp, separators=(",", ":"))

        if not isinstance(payload, dict):
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "invalid_request"},
            }
            return json.dumps(resp, separators=(",", ":"))

        resp = self.handle_jsonrpc(
            agent_id=agent_id,
            request=payload,
            approval_token=approval_token,
            now=now,
        )
        return json.dumps(resp, separators=(",", ":"))

    def serve_stdio(
        self,
        *,
        agent_id: str,
        in_stream: TextIO | None = None,
        out_stream: TextIO | None = None,
    ) -> int:
        """Process newline-delimited MCP JSON-RPC 2.0 requests from a stdio stream."""
        src = sys.stdin if in_stream is None else in_stream
        dst = sys.stdout if out_stream is None else out_stream
        handled = 0
        for line in src:
            stripped = line.strip()
            if not stripped:
                continue
            dst.write(self.handle_jsonrpc_line(agent_id=agent_id, raw_line=stripped) + "\n")
            dst.flush()
            handled += 1
        return handled
