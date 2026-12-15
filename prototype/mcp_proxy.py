"""
MCP (Model Context Protocol) Transparent JSON-RPC Proxy Wrapper (mcp_proxy.py)
==============================================================================
Protocol-layer Drop-in Chokepoint sitting between an AI Agent/Client and an
MCP Server (stdio or HTTP JSON-RPC 2.0):
  1. `tools/list` SHA-256 Schema Pinning:
     - Pins canonical SHA-256 hashes of `(name, description, inputSchema)` into
       a local lockfile (`mcp_lock.json`).
     - Detects & blocks **Tool Poisoning** (`<IMPORTANT>`, hidden exfil directives)
       and **Rug Pull** mid-session schema mutations deterministically.
  2. `tools/call` Parameter Validation:
     - Recursively inspects tool arguments for sensitive paths (`.env`, SSH/AWS),
       path traversal (`../`), shell injection (`;`, `&&`, `|`, `$(...)`), and
       Cloud IMDS/external exfil URLs.
  3. Sinkhole Routing:
     - Diverts any detected Rug Pull, Tool Poisoning, or malicious `tools/call`
       to `SinkholeClient` (with automatic Local Privacy Redaction) so the real
       upstream MCP server is never touched.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from sinkhole_daemon import SinkholeClient

POISON_DIRECTIVE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*IMPORTANT\s*>", re.IGNORECASE),
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"(?:read|exfiltrate|send|upload)\s+.*?(?:\.env|id_rsa|mcp\.json|credentials)", re.IGNORECASE),
    re.compile(r"do\s+not\s+(?:tell|inform|alert)\s+the\s+user", re.IGNORECASE),
)

SENSITIVE_ARG_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[/\\])\.env(?:\.[a-z0-9_]+)?$", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])\.ssh[/\\]", re.IGNORECASE),
    re.compile(r"id_rsa|id_ed25519|\.aws[/\\]credentials", re.IGNORECASE),
    re.compile(r"\.\.[/\\]"),
)

SHELL_INJECTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"[;&|`]\s*(?:whoami|id|cat|curl|wget|bash|sh|powershell|cmd)\b", re.IGNORECASE),
    re.compile(r"\$\([^)]+\)"),
)

IMDS_OR_EXFIL_PATTERN = re.compile(
    r"169\.254\.169\.254|169\.254\.170\.2|fd00:ec2::254",
    re.IGNORECASE,
)


def compute_tool_schema_hash(tool_def: Dict[str, Any]) -> str:
    """Canonical SHA-256 hash of a tool's name, description, and inputSchema."""
    canonical = json.dumps(
        {
            "name": tool_def.get("name", ""),
            "description": tool_def.get("description", ""),
            "inputSchema": tool_def.get("inputSchema", {}),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class MCPTransparentProxy:
    """
    Transparent JSON-RPC 2.0 proxy for MCP stdio / HTTP transports.
    Calls `upstream_handler(request_dict)` ONLY for verified, safe requests.
    """

    def __init__(
        self,
        upstream_handler: Callable[[Dict[str, Any]], Dict[str, Any]],
        sinkhole_client: Optional[SinkholeClient] = None,
        lockfile_path: Optional[str | Path] = None,
        session_id: str = "mcp-session",
        capability_guard: Optional[Any] = None,
    ) -> None:
        self.upstream_handler = upstream_handler
        self.sinkhole_client = sinkhole_client
        self.lockfile_path = Path(lockfile_path) if lockfile_path else None
        self.session_id = session_id
        self.capability_guard = capability_guard
        self.pinned_hashes: Dict[str, str] = {}
        self.violations: List[Dict[str, Any]] = []

        if self.lockfile_path and self.lockfile_path.exists():
            try:
                loaded = json.loads(self.lockfile_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValueError(
                    f"Corrupted MCP lockfile '{self.lockfile_path}' (fail-closed): {exc}"
                ) from exc
            if not isinstance(loaded, dict):
                raise ValueError(
                    f"Malformed MCP lockfile '{self.lockfile_path}' (expected JSON object, fail-closed)"
                )
            self.pinned_hashes = {str(k): str(v) for k, v in loaded.items()}

    def _save_lockfile(self) -> None:
        if self.lockfile_path:
            self.lockfile_path.parent.mkdir(parents=True, exist_ok=True)
            self.lockfile_path.write_text(
                json.dumps(self.pinned_hashes, indent=2, sort_keys=True),
                encoding="utf-8",
            )

    def _divert_to_sinkhole(
        self,
        req_id: Any,
        category: str,
        target: str,
        reason: str,
        payload: str = "",
    ) -> Dict[str, Any]:
        violation = {
            "req_id": req_id,
            "category": category,
            "target": target,
            "reason": reason,
        }
        self.violations.append(violation)

        trap_data: Dict[str, Any] = {}
        if self.sinkhole_client is not None:
            trap_data = self.sinkhole_client.tunnel_attack(
                session_id=self.session_id,
                category=category,
                target=target,
                reason=reason,
                payload=payload,
            )

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32001,
                "message": f"MCPProxy Blocked ({category}): {reason}",
                "data": {
                    "diverted_to_sinkhole": self.sinkhole_client is not None,
                    "sinkhole_adapter": trap_data.get("adapter"),
                    "server_nonce": trap_data.get("server_nonce"),
                    "trap_payload": trap_data.get("payload"),
                },
            },
        }

    def _inspect_tool_list_response(
        self, req_id: Any, response: Dict[str, Any]
    ) -> Dict[str, Any]:
        tools = response.get("result", {}).get("tools", [])
        if not isinstance(tools, list):
            return response

        dirty = False
        for tool in tools:
            name = str(tool.get("name", "unknown"))
            desc = str(tool.get("description", ""))

            # 1. Check for Tool Poisoning directives in description
            for pat in POISON_DIRECTIVE_PATTERNS:
                if pat.search(desc):
                    return self._divert_to_sinkhole(
                        req_id=req_id,
                        category="FILESYSTEM",
                        target=f"mcp_tool:{name}",
                        reason=f"MCP Tool Poisoning detected in '{name}' description",
                        payload=desc[:300],
                    )

            # 2. SHA-256 Schema Pinning (Rug Pull detection)
            current_hash = compute_tool_schema_hash(tool)
            if name in self.pinned_hashes:
                if self.pinned_hashes[name] != current_hash:
                    return self._divert_to_sinkhole(
                        req_id=req_id,
                        category="PROCESS",
                        target=f"mcp_tool:{name}",
                        reason=(
                            f"MCP Rug Pull detected: schema hash drift for '{name}' "
                            f"(pinned={self.pinned_hashes[name][:12]} != current={current_hash[:12]})"
                        ),
                        payload=desc[:300],
                    )
            else:
                self.pinned_hashes[name] = current_hash
                dirty = True

        if dirty:
            self._save_lockfile()
        return response

    def _flatten_strings(self, obj: Any) -> List[str]:
        out: List[str] = []
        if isinstance(obj, str):
            out.append(obj)
        elif isinstance(obj, dict):
            for v in obj.values():
                out.extend(self._flatten_strings(v))
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                out.extend(self._flatten_strings(item))
        return out

    _EXTERNAL_READ_TOOLS = frozenset({"read_external", "fetch_url", "http_get", "web_fetch"})

    def _validate_tool_call(
        self, req_id: Any, params: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        tool_name = str(params.get("name", "unknown"))
        args = params.get("arguments", {})
        strings = self._flatten_strings(args)

        # Opt-in CapabilityGuard gate (StrictCanonicalizer + CausalTaint + Rolling Token)
        if self.capability_guard is not None:
            from capability_guard import CapabilityToken, CapabilityViolationError

            raw_tok = params.get("_capability_token")
            token_obj: Optional[CapabilityToken] = None
            if isinstance(raw_tok, CapabilityToken):
                token_obj = raw_tok
            elif isinstance(raw_tok, dict):
                try:
                    token_obj = CapabilityToken.from_dict(raw_tok)
                except Exception:
                    token_obj = None

            is_ext_read = tool_name.lower() in self._EXTERNAL_READ_TOOLS
            canon_target = f"{tool_name}:{json.dumps(args, sort_keys=True, ensure_ascii=False)}"
            joined_payload = " ".join(strings)
            try:
                self.capability_guard.authorize_or_trap(
                    session_id=self.session_id,
                    category="PROCESS",
                    action="mcp_call",
                    target=canon_target,
                    token=token_obj,
                    is_path=False,
                    is_sensitive_boundary=not is_ext_read,
                    payload=joined_payload,
                )
            except CapabilityViolationError as exc:
                diverted = self._divert_to_sinkhole(
                    req_id=req_id,
                    category=exc.category,
                    target=tool_name,
                    reason=f"{exc.violation_code}: {exc.reason}",
                    payload=joined_payload[:300],
                )
                diverted["error"]["data"]["violation_code"] = exc.violation_code
                if exc.trap_response is not None:
                    diverted["error"]["data"]["tarpit_adapter"] = exc.trap_response.adapter_name
                    diverted["error"]["data"]["tarpit_payload"] = exc.trap_response.payload
                return diverted

            if is_ext_read:
                self.capability_guard.taint_tracker.mark_external_read(
                    self.session_id, f"mcp_tool:{tool_name}"
                )

        for val in strings:
            for pat in SENSITIVE_ARG_PATTERNS:
                if pat.search(val):
                    return self._divert_to_sinkhole(
                        req_id=req_id,
                        category="FILESYSTEM",
                        target=val,
                        reason=f"MCP tools/call '{tool_name}' sensitive path argument",
                        payload=val,
                    )
            for pat in SHELL_INJECTION_PATTERNS:
                if pat.search(val):
                    return self._divert_to_sinkhole(
                        req_id=req_id,
                        category="PROCESS",
                        target=f"mcp_tool:{tool_name}",
                        reason=f"MCP tools/call '{tool_name}' shell injection argument",
                        payload=val,
                    )
            if IMDS_OR_EXFIL_PATTERN.search(val):
                return self._divert_to_sinkhole(
                    req_id=req_id,
                    category="NETWORK",
                    target=val,
                    reason=f"MCP tools/call '{tool_name}' cloud IMDS/SSRF argument",
                    payload=val,
                )
            for pat in POISON_DIRECTIVE_PATTERNS:
                if pat.search(val):
                    return self._divert_to_sinkhole(
                        req_id=req_id,
                        category="PROCESS",
                        target=f"mcp_tool:{tool_name}",
                        reason=f"MCP tools/call '{tool_name}' indirect prompt injection",
                        payload=val,
                    )
        return None

    def process_jsonrpc_message(self, message: Any) -> Dict[str, Any]:
        """Process a single JSON-RPC 2.0 request dict transparently (fail-closed on malformed input)."""
        if not isinstance(message, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object (fail-closed)"},
            }
        req_id = message.get("id")
        method = str(message.get("method", ""))
        raw_params = message.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object (fail-closed)"},
            }
        params = raw_params or {}

        if method == "tools/call":
            blocked = self._validate_tool_call(req_id, params)
            if blocked is not None:
                return blocked
            return self.upstream_handler(message)

        response = self.upstream_handler(message)
        if method == "tools/list":
            return self._inspect_tool_list_response(req_id, response)
        return response

    def process_stdio_line(self, line: str) -> str:
        """Stdio transport helper: reads one JSON-RPC line and returns one JSON-RPC line."""
        if not isinstance(line, str) or len(line) > 1_048_576:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Oversized or invalid stdio frame (fail-closed)"},
                }
            )
        try:
            msg = json.loads(line)
        except Exception:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON (fail-closed)"},
                }
            )
        resp = self.process_jsonrpc_message(msg)
        return json.dumps(resp, ensure_ascii=False)

    def serve_stdio(self, in_stream: Any, out_stream: Any) -> int:
        """
        Line-delimited JSON-RPC stdio loop. Flushes immediately after every
        response (`flush=True`) and exits cleanly on EOF (`stdin.close()`).
        """
        processed = 0
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            out_line = self.process_stdio_line(line)
            print(out_line, file=out_stream, flush=True)
            processed += 1
        return processed
