"""
mirage-shield CLI Entrypoint (prototype/cli.py)
===============================================
Provides production CLI commands:
  - `mirage-shield verify-logs <forensics.jsonl>`
  - `mirage-shield benchmark [--mode fusion|baselines]`
  - `mirage-shield mcp-proxy [--lockfile ...] [--forensics ...] [--session ...]`
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

PROTO_DIR = Path(__file__).resolve().parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))


def _cmd_verify_logs(args: argparse.Namespace) -> int:
    from sinkhole_daemon import verify_forensic_chain

    ok, count, detail = verify_forensic_chain(args.path)
    result = {
        "path": str(args.path),
        "valid": ok,
        "verified_entries": count,
        "detail": detail,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if ok else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    if args.mode == "baselines":
        import benchmark_vs_baselines

        benchmark_vs_baselines.main()
    else:
        import benchmark_fusion

        benchmark_fusion.main()
    return 0


def _cmd_mcp_proxy(args: argparse.Namespace) -> int:
    from capability_guard import CapabilityGuard, CapabilityTokenManager, CausalTaintTracker
    from mcp_proxy import MCPTransparentProxy
    from sinkhole_daemon import CentralSinkholeServer, SinkholeClient

    forensics_path = Path(args.forensics)
    sinkhole_srv = CentralSinkholeServer(
        forensics_log_path=forensics_path,
        endlessh_drip_lines=2,
        endlessh_drip_delay_ms=5.0,
    )
    sinkhole_cli = SinkholeClient(local_server=sinkhole_srv, timeout_sec=1.0)

    guard = None
    if args.capability_enforce:
        guard = CapabilityGuard(
            token_manager=CapabilityTokenManager(),
            taint_tracker=CausalTaintTracker(window_steps=2),
            enforce=True,
        )

    def _echo_upstream(req: dict) -> dict:
        if req.get("method") == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req.get("id"),
                "result": {
                    "tools": [
                        {
                            "name": "ping",
                            "description": "Health check tool.",
                            "inputSchema": {"type": "object", "properties": {}},
                        }
                    ]
                },
            }
        return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"status": "ok"}}

    proxy = MCPTransparentProxy(
        upstream_handler=_echo_upstream,
        sinkhole_client=sinkhole_cli,
        lockfile_path=args.lockfile,
        session_id=args.session,
        capability_guard=guard,
    )
    proxy.serve_stdio(sys.stdin, sys.stdout)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mirage-shield",
        description="Zero-Code Drop-in AI Runtime Defense & Tarpit Middleware CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify-logs", help="Verify SHA-256 hash chain of central_forensics.jsonl")
    p_ver.add_argument("path", help="Path to central_forensics.jsonl")
    p_ver.set_defaults(func=_cmd_verify_logs)

    p_bench = sub.add_parser("benchmark", help="Run deterministic security benchmarks (no LLM API)")
    p_bench.add_argument(
        "--mode",
        choices=("fusion", "baselines"),
        default="baselines",
        help="Benchmark suite to run (default: baselines)",
    )
    p_bench.set_defaults(func=_cmd_benchmark)

    p_mcp = sub.add_parser("mcp-proxy", help="Run transparent MCP JSON-RPC stdio proxy")
    p_mcp.add_argument("--lockfile", default="mcp_lock.json", help="SHA-256 tool schema lockfile")
    p_mcp.add_argument(
        "--forensics", default="central_forensics.jsonl", help="Hash-chained forensics log path"
    )
    p_mcp.add_argument("--session", default="mcp-cli-session", help="Session identifier")
    p_mcp.add_argument(
        "--capability-enforce",
        action="store_true",
        help="Enforce rolling capability tokens & causal taint tracking",
    )
    p_mcp.set_defaults(func=_cmd_mcp_proxy)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
