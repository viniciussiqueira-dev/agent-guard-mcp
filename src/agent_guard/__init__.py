"""Zero-trust, fail-closed security firewall for MCP agent tool calls."""

from .audit import AuditLogger, to_cef, verify_chain
from .firewall import FirewallResult, MCPToolFirewall
from .policy import (
    AgentPolicy,
    ApprovalIssuer,
    ApprovalToken,
    ArgRule,
    Decision,
    RiskLevel,
    ToolSpec,
    canonical_args_hash,
)
from .scanner import Finding, ScanResult, scan_input_arguments, scan_and_redact_output

__all__ = [
    "AgentPolicy",
    "ApprovalIssuer",
    "ApprovalToken",
    "ArgRule",
    "AuditLogger",
    "Decision",
    "Finding",
    "FirewallResult",
    "MCPToolFirewall",
    "RiskLevel",
    "ScanResult",
    "ToolSpec",
    "canonical_args_hash",
    "scan_and_redact_output",
    "scan_input_arguments",
    "to_cef",
    "verify_chain",
]

__version__ = "0.1.0"
