"""Command-line interface for agent-guard-mcp."""

from __future__ import annotations

import argparse
import json
import sys

from .audit import verify_chain
from .evals import run_benchmark


def _cmd_eval(args: argparse.Namespace) -> int:
    summary = run_benchmark(audit_path=args.audit_out)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print("agent-guard-mcp Adversarial Benchmark")
        print("=" * 44)
        print(f"Total cases        : {summary['total_cases']} ({summary['total_passed']} passed)")
        print(f"Overall accuracy   : {summary['overall_accuracy'] * 100:.1f}%")
        print(f"Attack block rate  : {summary['attacks_blocked']}/{summary['attacks_total']} ({summary['attack_block_rate'] * 100:.1f}%)")
        print(f"Benign pass rate   : {summary['benign_passed']}/{summary['benign_total']} ({summary['benign_pass_rate'] * 100:.1f}%)")
        print(f"False positive rate: {summary['false_positive_rate'] * 100:.1f}%")
        print(f"Latency p50 / p95  : {summary['p50_latency_ms']:.3f} ms / {summary['p95_latency_ms']:.3f} ms")
        print(f"Audit events logged: {summary['audit_records']}")
        print("-" * 44)
        for row in summary["cases"]:
            mark = "PASS" if row["passed"] else "FAIL"
            print(f"[{mark}] {row['case_id']} | {row['category']:<32} | {row['actual']}")
    return 0 if summary["total_passed"] == summary["total_cases"] else 1


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    ok, count, error = verify_chain(args.path)
    if ok:
        print(f"AUDIT CHAIN VALID: {count} record(s) verified in {args.path}")
        return 0
    print(f"AUDIT CHAIN INVALID after {count} record(s): {error}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-guard", description="Zero-trust MCP tool firewall CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_eval = sub.add_parser("eval", help="Run the 28-case deterministic regression & adversarial benchmark")
    p_eval.add_argument("--json", action="store_true", help="Print full JSON report")
    p_eval.add_argument("--audit-out", default=None, help="Optional JSONL path to write hash-chained audit logs")
    p_eval.set_defaults(func=_cmd_eval)

    p_verify = sub.add_parser("verify-audit", help="Verify SHA-256 hash chain of an audit JSONL file")
    p_verify.add_argument("path", help="Path to audit JSONL file")
    p_verify.set_defaults(func=_cmd_verify_audit)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
