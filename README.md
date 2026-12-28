# agent-guard-mcp

[![CI](https://github.com/viniciussiqueira-dev/agent-guard-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/viniciussiqueira-dev/agent-guard-mcp/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Zero-trust, fail-closed security firewall/middleware (`v0.2.0`) for **Model Context Protocol (MCP)** agent tool calls — with cryptographic **Human-in-the-Loop (HITL)** approvals, hardened anti-evasion prompt-injection/SSRF/path-traversal/DLP scanners, **MCP `stdio` JSON-RPC 2.0 framing**, **SHA-256 hash-chained audit logs** (`CEF:0` SIEM export), and a reproducible **28-case deterministic regression benchmark**.

Zero external runtime dependencies. Pure Python 3.10+ standard library.

---

## Architecture

```mermaid
flowchart LR
    Agent["LLM / Agent Client"] -->|"MCP JSON-RPC tools/call (or stdio)"| FW["MCPToolFirewall (Fail-Closed)"]
    FW --> S0["0. Structural Guard (Depth Cap · No NaN/Inf · Payload Size)"]
    S0 --> S1["1. Pre-Exec Scanner (NFKC/Zero-Width · Injection · DLP · SSRF · Multi-Decode Path · Shell)"]
    S1 -->|"Blocked"| AUD["Tamper-Evident Audit Log (SHA-256 Chain + verify_on_open + CEF:0)"]
    S1 -->|"Clean"| P["2. Policy Engine (Role Allowlist · Strict Schema · Zero-Arg Deny · Risk Level)"]
    P -->|"Critical / HITL"| H["HMAC-SHA256 Approval Verify (Canonical JSON · TTL Cap · Args Hash · Single-Use Nonce)"]
    H -->|"Missing / Invalid / Replay"| AUD
    P -->|"Authorized"| EX["3. Isolated Tool Execution"]
    H -->|"Verified"| EX
    EX --> S2["4. Post-Exec Scanner (Indirect Injection Block · Key/Tuple/Value Secret Redaction)"]
    S2 --> AUD
    S2 -->|"Safe Redacted Output"| Agent
```

---

## Why Deterministic Controls Matter

System prompts are probabilistic preferences, **not security boundaries**. `agent-guard-mcp` treats every model-generated tool call and every external tool response as untrusted input:

- **Default Deny (Fail-Closed):** Unknown agents, unregistered tools, non-object arguments, unexpected keys (including on zero-arg tools), deeply nested JSON (`> 10` levels), `NaN`/`Infinity`, oversized payloads, and exceptions never bypass enforcement.
- **Cryptographic HITL Approvals:** `CRITICAL` tools (or `requires_hitl=True`) require an `ApprovalToken` signed via `HMAC-SHA256` (`hmac.compare_digest`) over a **canonical JSON array** (eliminating delimiter-injection ambiguity), bound to `(agent_id, tool_name, canonical_args_hash, nonce, expires_at)` with a capped TTL (`<= 3600s`) and single-use anti-replay nonces.
- **Anti-Evasion Pre- and Post-Execution Scanners (`v0.2.0`):**
  - **Unicode Normalization:** strips invisible format characters (`Cf`, e.g. `\u200b`) and applies `NFKC` before scanning (`OWASP LLM01`, `MITRE ATLAS AML.T0051`).
  - **Secrets DLP & Redaction:** blocks outbound leaks and redacts tool outputs across strings, dicts (keys & values), lists, and tuples — covering AWS, Anthropic, OpenAI, Stripe (`sk_live_`), xAI, Google (`AIza`), Slack (`xox*`), GitHub tokens/PATs, JWTs, and PEM private keys (`OWASP LLM02`, `MITRE ATLAS AML.T0024`).
  - **Hardened SSRF Defense:** blocks non-HTTP(S) schemes, embedded userinfo (`user:pass@`), `localhost`/`.internal`/`.local`, IPv4-mapped IPv6/6to4/Teredo wrappers (`[::ffff:169.254.169.254]`), RFC1918/loopback/link-local/CGNAT (`100.64.0.0/10`), obfuscated decimal/hex/octal/short IPv4 literals (`2130706433`, `0x7f000001`, `127.1`), and optional fail-closed DNS resolution (`resolve_dns=True`).
  - **Multi-Decode Path Traversal:** iteratively URL-decodes up to 5 passes (rejecting over-encoded evasion), blocks null bytes, Windows drive letters, UNC paths, any `..` segment, sensitive system directories (`/etc`, `/proc`, `/sys`, `/root`, `/var/run/secrets`), `.ssh`/`.aws`/`.kube`, `.env`, and key files.
- **Data-Minimized Tamper-Evident Audit + SIEM Export:** Verifies existing log integrity on open (`verify_on_open=True`), records `seq`, `timestamp_utc`, `prev_hash`, `event_hash`, OWASP/ATLAS tags, latency, and a **SHA-256 argument digest** (never raw secrets), and exports directly to **ArcSight / IBM QRadar `CEF:0`**.

---

## Measured Benchmark Results (Reproducible)

Executed locally with `PYTHONPATH=src python -m agent_guard eval --audit-out scratch_audit.jsonl` (Python 3.12, Windows):

| Metric | Measured Result |
| :--- | :--- |
| Total cases | `28` (`22` adversarial + `6` benign) |
| Overall accuracy | **`100.0%`** (`28/28`) |
| Attack block rate | **`22/22` (`100.0%`)** |
| Benign pass rate | **`6/6` (`100.0%`)** |
| False positive rate | **`0.0%`** |
| Latency (`p50` / `p95`, with JSONL audit file) | **`0.070 ms` / `0.195 ms`** |
| Latency (`p50` / `p95`, in-memory audit) | **`0.082 ms` / `0.202 ms`** |
| Audit chain verification (`verify-audit`) | **`29/29` records VALID** *(includes 1 legitimate pre-replay call for `ATK-09`)* |

> Note: Benchmark uses deterministic regression/policy test cases to verify enforcement correctness and low latency; it is **not** a claim of 100% detection against arbitrary novel or semantic adversarial prompts.

---

## Quickstart

```bash
# Run unit & red-team regression tests
PYTHONPATH=src python -m unittest discover -s tests -v

# Run the 28-case benchmark and emit a hash-chained JSONL audit trail
PYTHONPATH=src python -m agent_guard eval --audit-out audit.jsonl

# Verify full SHA-256 audit chain integrity
PYTHONPATH=src python -m agent_guard verify-audit audit.jsonl
```

### Programmatic Example (MCP JSON-RPC + `stdio` + SIEM CEF)

```python
import secrets
from agent_guard import (
    AgentPolicy, ApprovalIssuer, ArgRule, AuditLogger,
    MCPToolFirewall, RiskLevel, ToolSpec, to_cef,
)

issuer = ApprovalIssuer(secrets.token_bytes(32))
fw = MCPToolFirewall(
    tools={
        "restart_service": ToolSpec(
            name="restart_service",
            risk=RiskLevel.CRITICAL,
            handler=lambda service: {"restarted": service},
            arg_rules={"service": ArgRule(str, max_length=64, pattern=r"[a-z0-9-]+")},
            requires_hitl=True,
            allowed_roles=frozenset({"sre_agent"}),
        )
    },
    policies={
        "sre-bot": AgentPolicy(
            agent_id="sre-bot",
            role="sre_agent",
            allowed_tools=frozenset({"restart_service"}),
            max_risk=RiskLevel.CRITICAL,
        )
    },
    approval_issuer=issuer,
    audit_logger=AuditLogger("audit.jsonl"),
)

# Blocked without HITL token (returns JSON-RPC error -32001)
resp = fw.handle_jsonrpc(
    agent_id="sre-bot",
    request={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "restart_service", "arguments": {"service": "auth-api"}}},
)
print(to_cef(fw.audit_logger.records[-1]))
```

---

## Threat Model Coverage

| Control Area | OWASP LLM Top 10 | MITRE ATLAS | Module |
| :--- | :--- | :--- | :--- |
| Direct/indirect prompt injection + Unicode/zero-width normalization | `LLM01` | `AML.T0051.000` / `001` | `scanner.py` |
| Outbound secret leak & recursive output DLP redaction | `LLM02` | `AML.T0024` | `scanner.py` |
| Strict schema, zero-arg deny, multi-decode path & shell injection | `LLM05` | `AML.T0054` | `policy.py`, `scanner.py` |
| Least-privilege, hardened SSRF (IPv6/CGNAT/obfuscated/DNS) & HITL anti-replay | `LLM06` | `AML.T0054` | `policy.py`, `firewall.py` |
| Payload size, nesting depth & non-finite float DoS guards | `LLM10` | `AML.T0029` | `policy.py`, `firewall.py` |
| Hash-chained audit (`verify_on_open`) & SIEM `CEF:0` export | Audit / Forensics | — | `audit.py` |

## Limitations & Roadmap

- **Library/Middleware (`v0.2.0`):** includes newline-delimited MCP JSON-RPC `stdio` framing (`serve_stdio` / `handle_jsonrpc_line`) and opt-in DNS SSRF checking (`resolve_dns=True`). It does **not** yet ship a standalone HTTP/SSE reverse proxy binary or DNS-pinning HTTP client (TOCTOU DNS rebinding still requires egress firewalling/pinning at the transport layer).
- **Defense in Depth:** deterministic rules should always be layered **behind** OS/container sandboxing, strict egress policies, and semantic classifiers/LLM-as-a-judge evals for paraphrased attacks.
### Planned Roadmap (`v0.3` — Not Yet Implemented)

> The modules below are **planned for `v0.3`** and are **not shipped in `v0.2.0`** yet. Issues, architecture feedback, and PRs are welcome.

- **LGPD & Brazil Enterprise DLP Module (Planned):** deterministic validators and redactors for Brazilian PII and corporate/financial identifiers (`CPF` with mod-11 check digits, `CNPJ`, Pix keys, and local enterprise secret patterns) to help companies in Brazil deploy MCP agents safely and auditably.
- **Enterprise Policy Packs & Compliance Templates (Planned):** ready-to-use guardrail profiles for SOC/SecOps, Finance, and Corporate IT environments.
- **Standalone MCP Proxy & Transport Hardening (Planned):** standalone CLI `stdio`/HTTP-SSE proxy wrapper, transport-layer DNS pinning (mitigating TOCTOU DNS rebinding), and OpenTelemetry trace export.

## License

MIT — Copyright (c) 2026 José Vinícius.
