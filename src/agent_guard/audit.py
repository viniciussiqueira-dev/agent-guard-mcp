"""Tamper-evident SHA-256 hash-chained JSONL audit logger and SIEM CEF exporter."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_event_hash(record_without_hash: dict[str, Any]) -> str:
    """Compute SHA-256 chain hash over an audit event without its event_hash field."""
    return hashlib.sha256(_canonical_json(record_without_hash)).hexdigest()


def _escape_cef_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def _escape_cef_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def to_cef(record: dict[str, Any]) -> str:
    """Format an audit record as ArcSight/QRadar Common Event Format (CEF:0)."""
    decision = str(record.get("decision", "unknown"))
    severity = 2 if decision == "executed" else (6 if decision == "requires_approval" else 8)
    event_name = f"MCP Tool {decision.replace('_', ' ').title()}"
    signature_id = _escape_cef_header(str(record.get("reason", "unknown")))
    tags = ",".join(record.get("owasp_tags", []))
    ext = (
        f"act={_escape_cef_value(decision)} "
        f"suid={_escape_cef_value(str(record.get('agent_id', 'unknown')))} "
        f"cs1={_escape_cef_value(str(record.get('tool_name', 'unknown')))} cs1Label=ToolName "
        f"cs2={_escape_cef_value(str(record.get('args_digest', '')))} cs2Label=ArgsDigest "
        f"cs3={_escape_cef_value(tags)} cs3Label=OWASPTags "
        f"cs4={_escape_cef_value(str(record.get('event_hash', '')))} cs4Label=ChainHash "
        f"cn1={int(record.get('seq', 0))} cn1Label=Seq "
        f"rt={_escape_cef_value(str(record.get('timestamp_utc', '')))}"
    )
    return f"CEF:0|AgentGuard|MCPFirewall|0.2.0|{signature_id}|{_escape_cef_header(event_name)}|{severity}|{ext}"


class AuditLogger:
    """Append-only, hash-chained, data-minimized audit trail (never logs raw secrets)."""

    def __init__(self, path: str | Path | None = None, *, verify_on_open: bool = True) -> None:
        self._path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH
        self._records: list[dict[str, Any]] = []

        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.exists() and self._path.stat().st_size > 0:
                if verify_on_open:
                    ok, count, err = verify_chain(self._path)
                    if not ok:
                        raise ValueError(
                            f"existing audit log failed integrity verification after {count} record(s): {err}"
                        )
                lines = [ln for ln in self._path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if lines:
                    last = json.loads(lines[-1])
                    self._seq = int(last["seq"])
                    self._last_hash = str(last["event_hash"])

    @property
    def records(self) -> list[dict[str, Any]]:
        """Return a shallow copy of in-memory audit records."""
        with self._lock:
            return list(self._records)

    def append(
        self,
        *,
        agent_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        args_digest: str,
        owasp_tags: tuple[str, ...] | list[str] = (),
        atlas_tags: tuple[str, ...] | list[str] = (),
        redaction_count: int = 0,
        latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        """Append one immutable hash-chained record to memory and optional JSONL file."""
        with self._lock:
            self._seq += 1
            body: dict[str, Any] = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "prev_hash": self._last_hash,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "decision": decision,
                "reason": reason,
                "args_digest": args_digest,
                "owasp_tags": list(owasp_tags),
                "atlas_tags": list(atlas_tags),
                "redaction_count": redaction_count,
                "latency_ms": round(latency_ms, 4),
            }
            event_hash = compute_event_hash(body)
            record = {**body, "event_hash": event_hash}
            self._last_hash = event_hash
            self._records.append(record)

            if self._path is not None:
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")

            return record


def verify_chain(path: str | Path) -> tuple[bool, int, str | None]:
    """Verify full integrity, sequence continuity, and hash links of an audit JSONL file."""
    p = Path(path)
    if not p.exists():
        return False, 0, f"audit file not found: {p}"

    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH
    expected_seq = 1

    for idx, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, idx - 1, f"invalid JSON at line {idx}: {exc}"

        if not isinstance(record, dict) or "event_hash" not in record:
            return False, idx - 1, f"missing event_hash at line {idx}"

        if record.get("seq") != expected_seq:
            return False, idx - 1, f"sequence mismatch at line {idx}: expected {expected_seq}, got {record.get('seq')}"

        if record.get("prev_hash") != expected_prev:
            return False, idx - 1, f"prev_hash mismatch at line {idx}"

        recorded_hash = str(record["event_hash"])
        body = {k: v for k, v in record.items() if k != "event_hash"}
        recomputed = compute_event_hash(body)
        if recomputed != recorded_hash:
            return False, idx - 1, f"event_hash tampering detected at line {idx}"

        expected_prev = recorded_hash
        expected_seq += 1

    return True, len(lines), None
