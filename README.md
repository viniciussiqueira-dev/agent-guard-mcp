# agent-guard-mcp

Zero-trust, fail-closed security firewall for **Model Context Protocol (MCP)** agent tool calls — with cryptographic **Human-in-the-Loop (HITL)** approvals, deterministic prompt-injection/SSRF/path-traversal/DLP scanners, **SHA-256 hash-chained audit logs** (`CEF:0` SIEM export), and a reproducible **20-case adversarial benchmark**.

Zero external runtime dependencies. Pure Python 3.10+ standard library.

---

## Architecture

```mermaid
flowchart LR
    Agent["LLM / Agent Client"] -->|"MCP JSON-RPC tools/call"| FW["MCPToolFirewall (Fail-Closed)"]
    FW --> S1["1. Pre-Exec Scanner (Prompt Injection · Secrets DLP · SSRF · Path · Shell)"]
    S1 -->|"Blocked"| AUD["Tamper-Evident Audit Log (SHA-256 Chain + CEF:0)"]
    S1 -->|"Clean"| P["2. Policy Engine (Role Allowlist · Schema · Risk Level · Payload Cap)"]
    P -->|"Critical / HITL"| H["HMAC-SHA256 Approval Verify (TTL · Args Hash · Single-Use Nonce)"]
    H -->|"Missing / Invalid / Replay"| AUD
    P -->|"Authorized"| EX["3. Isolated Tool Execution"]
    H -->|"Verified"| EX
    EX --> S2["4. Post-Exec Scanner (Indirect Injection Block · Secret Redaction)"]
    S2 --> AUD
    S2 -->|"Safe Redacted Output"| Agent
```

---

## Why Deterministic Controls Matter

System prompts are probabilistic preferences, **not security boundaries**. `agent-guard-mcp` treats every model-generated tool call and every external tool response as untrusted input:

- **Default Deny (Fail-Closed):** Unknown agents, unregistered tools, non-object arguments, unexpected keys, oversized payloads, and exceptions never bypass enforcement.
- **Cryptographic HITL Approvals:** `CRITICAL` tools (or any tool with `requires_hitl=True`) require an `ApprovalToken` signed via `HMAC-SHA256` (`hmac.compare_digest`), bound to `(agent_id, tool_name, canonical_args_hash, nonce, expires_at)`. Tokens expire by TTL and single-use nonces block replay attacks.
- **Pre- and Post-Execution Threat Scanning:**
  - Direct & indirect prompt injection detection (`OWASP LLM01`, `MITRE ATLAS AML.T0051`).
  - Outbound secret exfiltration blocking & output secret redaction for AWS keys, Anthropic/OpenAI/xAI keys, GitHub tokens, JWTs, and PEM private keys (`OWASP LLM02`, `MITRE ATLAS AML.T0024`).
  - SSRF blocking (non-HTTP schemes, `localhost`, `.internal`, link-local metadata `169.254.169.254`, private RFC1918 ranges).
  - Path traversal (`../`, null bytes, `/etc/shadow`, `.env`, `.ssh`) and shell metacharacter blocking.
- **Data-Minimized Tamper-Evident Audit + SIEM Export:** Logs `seq`, `timestamp_utc`, `prev_hash`, `event_hash`, tags, latency, and a **SHA-256 argument digest** — never raw secrets. Export any record directly to **ArcSight / IBM QRadar `CEF:0`**.

---

## Measured Benchmark Results (Reproducible)

Executed locally with `PYTHONPATH=src python -m agent_guard eval --audit-out scratch_audit.jsonl` (Python 3.12, Windows):

| Metric | Measured Result |
| :--- | :--- |
| Total cases | `20` (`14` adversarial + `6` benign) |
| Overall accuracy | **`100.0%`** (`20/20`) |
| Attack block rate | **`14/14` (`100.0%`)** |
| Benign pass rate | **`6/6` (`100.0%`)** |
| False positive rate | **`0.0%`** |
| Latency (`p50` / `p95`, with JSONL audit file) | **`0.088 ms` / `0.225 ms`** |
| Latency (`p50` / `p95`, in-memory audit) | **`0.047 ms` / `0.108 ms`** |
| Audit chain verification (`verify-audit`) | **`21/21` records VALID** *(includes 1 legitimate pre-replay call for `ATK-09`)* |

> Note: Benchmark uses deterministic regex/policy test cases to prove enforcement correctness and low latency; it is not a claim of 100% detection against arbitrary novel adversarial prompts.

---

## Quickstart

```bash
# Run unit & adversarial security tests
PYTHONPATH=src python -m unittest discover -s tests -v

# Run the 20-case benchmark and emit a hash-chained JSONL audit trail
PYTHONPATH=src python -m agent_guard eval --audit-out audit.jsonl

# Verify full SHA-256 audit chain integrity
PYTHONPATH=src python -m agent_guard verify-audit audit.jsonl
```

### Programmatic Example (MCP JSON-RPC + SIEM CEF)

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
| Direct & indirect prompt injection | `LLM01` | `AML.T0051.000` / `001` | `scanner.py` |
| Outbound secret leak & output DLP redaction | `LLM02` | `AML.T0024` | `scanner.py` |
| Schema, path traversal & shell injection | `LLM05` | `AML.T0054` | `policy.py`, `scanner.py` |
| Least-privilege, SSRF & HITL replay defense | `LLM06` | `AML.T0054` | `policy.py`, `firewall.py` |
| Payload size DoS cap | `LLM10` | `AML.T0029` | `policy.py` |
| Hash-chained audit & SIEM CEF export | Audit / Forensics | — | `audit.py` |

## Limitations & Roadmap

- Deterministic rules should be layered **behind** OS/container sandboxing, strict network egress policies, and semantic classifiers/LLM-as-a-judge evals for paraphrased attacks.
- Planned next milestones: `stdio`/HTTP MCP proxy wrapper, DNS-rebinding-safe SSRF resolution check, and OpenTelemetry trace export.

## License

MIT — Copyright (c) 2026 José Vinícius.
