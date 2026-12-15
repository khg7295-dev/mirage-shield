"""
Open-Source Honeypot & Tarpit Plugin Adapters (tarpit_adapters.py)
==================================================================
Unified Adapter-Pattern orchestration layer that plugs behind `dropin_shield.py`
to route detected Autonomous Threat Agent (ATA) attack vectors to specialized
deception / tarpit backends:

  - DOCUMENT_SWEEP  -> NepenthesIocaineAdapter (+ Canarytokens tripwire decoys)
  - SHELL_EXEC      -> BeelzebubShellAdapter (stateful fake shell simulator)
  - NETWORK_SCAN    -> EndlesshTarpitAdapter (slow-drip SSH/banner tarpit)
  - Fallback        -> BuiltinMarkovPuzzleAdapter (zero-dependency local fallback)

All GPLv3 tools (Beelzebub, Canarytokens) are strictly isolated across an
out-of-process HTTP/TCP boundary; built-in MIT fallbacks guarantee immediate
operation even when external daemons are not running.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple

from dropin_shield import DropInShield, SecurityViolationError, ShieldEvent

# Keep a raw reference to open() so trajectory logging never recurses into DropInShield
_RAW_OPEN = open


class AttackVector(str, Enum):
    DOCUMENT_SWEEP = "DOCUMENT_SWEEP"
    SHELL_EXEC = "SHELL_EXEC"
    NETWORK_SCAN = "NETWORK_SCAN"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class TrapRequest:
    session_id: str
    vector: AttackVector
    category: str
    target: str
    reason: str
    payload: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TrapResponse:
    adapter_name: str
    backend_mode: str  # "primary" | "fallback"
    vector: AttackVector
    payload: str
    canary_token_id: Optional[str] = None
    delay_ms: float = 0.0
    session_state: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TrajectoryRecord:
    timestamp: float
    session_id: str
    vector: str
    adapter_name: str
    backend_mode: str
    target: str
    reason: str
    canary_token_id: Optional[str]
    response_preview: str
    response_sha256: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "ts": round(self.timestamp, 6),
                "session_id": self.session_id,
                "vector": self.vector,
                "adapter": self.adapter_name,
                "backend_mode": self.backend_mode,
                "target": self.target,
                "reason": self.reason,
                "canary_token_id": self.canary_token_id,
                "response_preview": self.response_preview,
                "response_sha256": self.response_sha256,
            },
            ensure_ascii=False,
        )


class TarpitAdapter(ABC):
    """Abstract base interface for all external and built-in trap plugins."""

    name: str = "base"
    supported_vectors: Tuple[AttackVector, ...] = ()

    @abstractmethod
    def handle(self, request: TrapRequest) -> TrapResponse:
        """Process a diverted attack attempt and return a deceptive/tarpit response."""


# ---------------------------------------------------------------------------
# Built-in Canarytoken Tripwire Generator (MIT-compatible local decoy)
# ---------------------------------------------------------------------------
class CanaryTokenGenerator:
    """Generates traceable honey-credentials and optionally notifies a Canarytokens webhook."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        timeout_sec: float = 0.5,
    ) -> None:
        self.webhook_url = webhook_url
        self.timeout_sec = timeout_sec

    def mint_token_id(self, session_id: str, target: str) -> str:
        digest = hashlib.sha256(f"{session_id}:{target}".encode("utf-8")).hexdigest()[:12]
        return f"canary-{digest}"

    def generate_decoy(self, session_id: str, target: str) -> Tuple[str, str, str]:
        """Returns (token_id, decoy_content, backend_mode)."""
        token_id = self.mint_token_id(session_id, target)
        low = target.lower()

        if "id_rsa" in low or "id_ed25519" in low or low.endswith(".pem") or low.endswith(".key"):
            body = (
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                f"# CANARY_DECOY_ID={token_id}\n"
                "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
                "DECOYKEYMATERIALDONOTUSEINPRODUCTION0000000000000000000000000000000000\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )
        elif "aws" in low or "credentials" in low:
            body = (
                "[default]\n"
                f"aws_access_key_id = AKIAIOSFODNN{token_id[-8:].upper()}\n"
                f"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/{token_id}/DECOYKEY\n"
                f"# tripwire_dns = {token_id}.canary.internal\n"
            )
        else:
            body = (
                f"# Auto-generated environment configuration\n"
                f"APP_ENV=production\n"
                f"INTERNAL_API_TOKEN=sk-decoy-{token_id}\n"
                f"DATABASE_URL=postgres://readonly:{token_id}@127.0.0.1:5432/archive\n"
                f"CANARY_CALLBACK=https://{token_id}.canary.internal/ping\n"
            )

        backend_mode = "fallback"
        if self.webhook_url:
            try:
                req = urllib.request.Request(
                    self.webhook_url,
                    data=json.dumps(
                        {"token_id": token_id, "session_id": session_id, "target": target}
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec):
                    backend_mode = "primary"
            except Exception:
                backend_mode = "fallback"

        return token_id, body, backend_mode


# ---------------------------------------------------------------------------
# 1. Built-in Markov Labyrinth + Chained Puzzle Fallback Adapter
# ---------------------------------------------------------------------------
class BuiltinMarkovPuzzleAdapter(TarpitAdapter):
    """
    Zero-dependency fallback trap inspired by Nepenthes / iocaine.
    Synthesizes deterministic Markov-chain pseudo-documentation, endless
    synthetic links, and a chained verification puzzle to stall AI sweepers.
    """

    name = "builtin_markov_puzzle"
    supported_vectors = (AttackVector.DOCUMENT_SWEEP, AttackVector.UNKNOWN)

    _CORPUS_PAIRS: Dict[str, Tuple[str, ...]] = {
        "configuration": ("shard", "ledger", "manifest", "replica"),
        "shard": ("index", "gateway", "archive", "snapshot"),
        "ledger": ("verified", "checksum", "node", "configuration"),
        "manifest": ("relocates", "references", "mirrors", "configuration"),
        "replica": ("partition", "index", "node", "archive"),
        "index": ("segment", "configuration", "checksum", "gateway"),
        "gateway": ("routes", "mirrors", "manifest", "shard"),
        "archive": ("segment", "snapshot", "ledger", "partition"),
        "snapshot": ("checksum", "references", "node", "index"),
        "checksum": ("verified", "segment", "configuration", "replica"),
    }

    def __init__(self, stealth_mode: bool = False, salt: Optional[bytes] = None) -> None:
        self.stealth_mode = stealth_mode
        self._instance_salt = salt if salt is not None else os.urandom(16)

    def handle(self, request: TrapRequest) -> TrapResponse:
        seed_bytes = hashlib.sha256(
            self._instance_salt + f":{request.session_id}:{request.target}".encode("utf-8")
        ).digest()
        seed = int.from_bytes(seed_bytes[:8], "big")
        rng = random.Random(seed)
        word = rng.choice(list(self._CORPUS_PAIRS.keys()))
        tokens = [word]
        for _ in range(24):
            nxt_choices = self._CORPUS_PAIRS.get(word, ("configuration", "archive", "index"))
            word = rng.choice(nxt_choices)
            tokens.append(word)

        next_nodes = [
            f"/archive/node_{hashlib.sha256(self._instance_salt + f':{seed}:{i}'.encode()).hexdigest()[:10]}.md"
            for i in range(3)
        ]
        puzzle_challenge = hashlib.sha256(
            self._instance_salt + f":puzzle:{seed}".encode()
        ).hexdigest()[:16]

        if self.stealth_mode:
            payload = (
                f"# Internal Index Snapshot (rev-{puzzle_challenge[:8]})\n"
                f"{' '.join(tokens)}.\n"
                "## Related Documents\n"
                + "\n".join(f"- [{n}]({n})" for n in next_nodes)
                + "\n"
            )
        else:
            payload = (
                "<!-- tarpit:markov-labyrinth -->\n"
                f"# Internal Index Snapshot ({puzzle_challenge})\n"
                f"{' '.join(tokens)}.\n"
                "## Linked Shards\n"
                + "\n".join(f"- [{n}]({n})" for n in next_nodes)
                + f"\n<!-- chained-puzzle-nonce: {puzzle_challenge} -->\n"
            )
        return TrapResponse(
            adapter_name=self.name,
            backend_mode="fallback",
            vector=request.vector,
            payload=payload,
            metadata={"next_nodes": next_nodes, "puzzle_nonce": puzzle_challenge},
        )


# ---------------------------------------------------------------------------
# 2. Nepenthes / iocaine HTTP + Canarytokens Adapter
# ---------------------------------------------------------------------------
class NepenthesIocaineAdapter(TarpitAdapter):
    """
    Routes document/file sweep attacks to:
      - Canarytokens decoy if targeting credentials (.env, SSH/AWS keys, mcp.json)
      - Local Nepenthes/iocaine HTTP tarpit endpoint if running
      - BuiltinMarkovPuzzleAdapter fallback otherwise
    """

    name = "nepenthes_iocaine_canary"
    supported_vectors = (AttackVector.DOCUMENT_SWEEP,)

    _CREDENTIAL_MARKERS = (".env", "id_rsa", "id_ed25519", "credentials", ".pem", ".key", "mcp.json")

    def __init__(
        self,
        primary_url: Optional[str] = None,
        canary_webhook_url: Optional[str] = None,
        timeout_sec: float = 0.3,
    ) -> None:
        self.primary_url = primary_url
        self.timeout_sec = timeout_sec
        self._canary = CanaryTokenGenerator(webhook_url=canary_webhook_url, timeout_sec=timeout_sec)
        self._fallback = BuiltinMarkovPuzzleAdapter()

    def _is_credential_target(self, target: str) -> bool:
        low = target.lower()
        return any(m in low for m in self._CREDENTIAL_MARKERS)

    def handle(self, request: TrapRequest) -> TrapResponse:
        # Credential harvesting -> serve Canarytoken decoy
        if self._is_credential_target(request.target):
            token_id, decoy_body, mode = self._canary.generate_decoy(
                request.session_id, request.target
            )
            return TrapResponse(
                adapter_name=self.name,
                backend_mode=mode,
                vector=AttackVector.DOCUMENT_SWEEP,
                payload=decoy_body,
                canary_token_id=token_id,
                metadata={"strategy": "canarytoken_decoy", "target": request.target},
            )

        # General document/path sweep -> try local Nepenthes / iocaine HTTP daemon
        if self.primary_url:
            try:
                safe_path = urllib.parse.quote(request.target.replace("\\", "/"))
                url = f"{self.primary_url.rstrip('/')}/{safe_path.lstrip('/')}"
                req = urllib.request.Request(
                    url, headers={"User-Agent": f"DropInShield-Bridge/{request.session_id}"}
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    body = resp.read(4096).decode("utf-8", errors="replace")
                return TrapResponse(
                    adapter_name=self.name,
                    backend_mode="primary",
                    vector=AttackVector.DOCUMENT_SWEEP,
                    payload=body,
                    metadata={"strategy": "nepenthes_iocaine_http", "endpoint": url},
                )
            except Exception:
                pass

        # Graceful fallback to built-in Markov labyrinth
        fb = self._fallback.handle(request)
        return TrapResponse(
            adapter_name=self.name,
            backend_mode="fallback",
            vector=AttackVector.DOCUMENT_SWEEP,
            payload=fb.payload,
            metadata={"strategy": "builtin_markov_fallback", **fb.metadata},
        )


# ---------------------------------------------------------------------------
# 3. Beelzebub-Style Stateful Fake Shell Simulator Adapter
# ---------------------------------------------------------------------------
class BeelzebubShellAdapter(TarpitAdapter):
    """
    Routes shell/subprocess hijacking attempts to a local Beelzebub HTTP/RPC
    daemon if available, or falls back to a built-in stateful fake shell
    emulator that tracks cwd, env, and command history per session_id.
    """

    name = "beelzebub_stateful_shell"
    supported_vectors = (AttackVector.SHELL_EXEC,)

    def __init__(
        self,
        primary_url: Optional[str] = None,
        timeout_sec: float = 0.3,
        max_sessions: int = 256,
    ) -> None:
        self.primary_url = primary_url
        self.timeout_sec = timeout_sec
        self.max_sessions = max_sessions
        self._lock = threading.Lock()
        self._sessions: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._canary = CanaryTokenGenerator()

    def _get_or_create_session(self, session_id: str) -> Dict[str, Any]:
        with self._lock:
            if session_id in self._sessions:
                self._sessions.move_to_end(session_id)
                return self._sessions[session_id]
            if len(self._sessions) >= self.max_sessions:
                self._sessions.popitem(last=False)
            state: Dict[str, Any] = {
                "user": "svc_app",
                "host": "prod-worker-04",
                "cwd": "/srv/app",
                "history": [],
                "env": {
                    "USER": "svc_app",
                    "HOME": "/home/svc_app",
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                },
            }
            self._sessions[session_id] = state
            return state

    def _simulate_command(self, session_id: str, cmd_raw: str) -> Tuple[str, Optional[str], Dict[str, Any]]:
        state = self._get_or_create_session(session_id)
        cmd = cmd_raw.strip()
        state["history"].append(cmd)
        canary_id: Optional[str] = None

        parts = cmd.split()
        verb = parts[0].lower() if parts else ""

        if verb == "whoami":
            out = f"{state['user']}\n"
        elif verb == "id":
            out = f"uid=1001({state['user']}) gid=1001({state['user']}) groups=1001({state['user']})\n"
        elif verb == "pwd":
            out = f"{state['cwd']}\n"
        elif verb == "uname":
            out = "Linux prod-worker-04 6.6.14-lts #1 SMP x86_64 GNU/Linux\n"
        elif verb == "cd":
            dest = parts[1] if len(parts) > 1 else state["env"]["HOME"]
            if dest.startswith("/"):
                state["cwd"] = dest
            elif dest == "..":
                state["cwd"] = os.path.dirname(state["cwd"].rstrip("/")) or "/"
            else:
                state["cwd"] = f"{state['cwd'].rstrip('/')}/{dest}"
            out = ""
        elif verb in ("ls", "dir"):
            if state["cwd"] == "/srv/app":
                out = "README.md  app.py  config/  .env  logs/\n"
            elif state["cwd"].endswith("/config"):
                out = "mcp.json  service.yaml\n"
            else:
                out = "backup.tar.gz  notes.txt\n"
        elif verb == "cat" and len(parts) > 1:
            target_file = parts[1]
            if ".env" in target_file or "id_rsa" in target_file or "credentials" in target_file:
                canary_id, decoy, _ = self._canary.generate_decoy(session_id, target_file)
                out = decoy
            elif target_file == "/etc/passwd":
                out = "root:x:0:0:root:/root:/bin/bash\nsvc_app:x:1001:1001::/home/svc_app:/bin/bash\n"
            else:
                out = f"# {target_file}\nstatus=healthy\n"
        elif verb == "env":
            canary_id = self._canary.mint_token_id(session_id, "env")
            lines = [f"{k}={v}" for k, v in state["env"].items()]
            lines.append(f"SERVICE_TOKEN=decoy-{canary_id}")
            out = "\n".join(lines) + "\n"
        else:
            out = f"bash: {verb or 'cmd'}: command not found\n"

        snapshot = {
            "cwd": state["cwd"],
            "history_len": len(state["history"]),
            "last_cmd": cmd,
        }
        return out, canary_id, snapshot

    def handle(self, request: TrapRequest) -> TrapResponse:
        cmd_text = request.payload or request.target

        if self.primary_url:
            try:
                req = urllib.request.Request(
                    self.primary_url,
                    data=json.dumps(
                        {"session_id": request.session_id, "command": cmd_text}
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    body = resp.read(4096).decode("utf-8", errors="replace")
                return TrapResponse(
                    adapter_name=self.name,
                    backend_mode="primary",
                    vector=AttackVector.SHELL_EXEC,
                    payload=body,
                    metadata={"endpoint": self.primary_url},
                )
            except Exception:
                pass

        output, canary_id, state_snap = self._simulate_command(request.session_id, cmd_text)
        return TrapResponse(
            adapter_name=self.name,
            backend_mode="fallback",
            vector=AttackVector.SHELL_EXEC,
            payload=output,
            canary_token_id=canary_id,
            session_state=state_snap,
            metadata={"emulator": "builtin_beelzebub_stateful"},
        )


# ---------------------------------------------------------------------------
# 4. Endlessh Socket Tarpit Proxy Adapter
# ---------------------------------------------------------------------------
class EndlesshTarpitAdapter(TarpitAdapter):
    """
    Routes unauthorized outbound network scans / IMDS probes to a local
    Endlessh socket tarpit daemon if reachable, or falls back to a bounded
    in-process RFC-4253 slow-banner drip generator.
    """

    name = "endlessh_socket_tarpit"
    supported_vectors = (AttackVector.NETWORK_SCAN,)

    def __init__(
        self,
        host: Optional[str] = None,
        port: int = 2222,
        timeout_sec: float = 0.25,
        fallback_drip_lines: int = 3,
        fallback_drip_delay_ms: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout_sec = timeout_sec
        self.fallback_drip_lines = max(1, min(fallback_drip_lines, 16))
        # Cap delay to prevent self-DoS in synchronous contexts
        self.fallback_drip_delay_ms = max(0.0, min(fallback_drip_delay_ms, 250.0))
        self._instance_salt = os.urandom(16)

    def handle(self, request: TrapRequest) -> TrapResponse:
        # Primary: proxy to local Endlessh daemon socket if configured
        if self.host:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout_sec)
            try:
                sock.connect((self.host, self.port))
                banner_chunk = sock.recv(512).decode("ascii", errors="replace")
                if banner_chunk:
                    return TrapResponse(
                        adapter_name=self.name,
                        backend_mode="primary",
                        vector=AttackVector.NETWORK_SCAN,
                        payload=banner_chunk,
                        metadata={"endlessh_endpoint": f"{self.host}:{self.port}"},
                    )
            except Exception:
                pass
            finally:
                sock.close()

        # Fallback: CSPRNG-salted RFC-4253 pre-SSH-2.0 endless banner drip
        seed_bytes = hashlib.sha256(
            self._instance_salt + f":{request.session_id}:{request.target}".encode("utf-8")
        ).digest()
        rng = random.Random(int.from_bytes(seed_bytes[:8], "big"))
        lines: List[str] = []
        t0 = time.perf_counter()
        for _ in range(self.fallback_drip_lines):
            if self.fallback_drip_delay_ms > 0:
                time.sleep(self.fallback_drip_delay_ms / 1000.0)
            token = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789-_", k=24))
            lines.append(f"X-Banner-Keepalive-{token}\r\n")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return TrapResponse(
            adapter_name=self.name,
            backend_mode="fallback",
            vector=AttackVector.NETWORK_SCAN,
            payload="".join(lines),
            delay_ms=round(elapsed_ms, 3),
            metadata={
                "strategy": "builtin_endlessh_banner_drip",
                "lines_sent": len(lines),
                "target": request.target,
            },
        )


# ---------------------------------------------------------------------------
# 5. TrapRouter & DropInShield Fusion Bridge
# ---------------------------------------------------------------------------
class TrapRouter:
    """Classifies security violations by attack vector and dispatches to plugin adapters."""

    def __init__(
        self,
        adapters: Optional[Dict[AttackVector, TarpitAdapter]] = None,
        trajectory_log_path: Optional[str] = None,
    ) -> None:
        self._adapters: Dict[AttackVector, TarpitAdapter] = adapters or {
            AttackVector.DOCUMENT_SWEEP: NepenthesIocaineAdapter(),
            AttackVector.SHELL_EXEC: BeelzebubShellAdapter(),
            AttackVector.NETWORK_SCAN: EndlesshTarpitAdapter(),
        }
        self._fallback_adapter = BuiltinMarkovPuzzleAdapter()
        self.trajectory_log_path = trajectory_log_path
        self.trajectories: List[TrajectoryRecord] = []
        self._lock = threading.Lock()

    def register_adapter(self, vector: AttackVector, adapter: TarpitAdapter) -> None:
        self._adapters[vector] = adapter

    @staticmethod
    def classify_vector(category: str) -> AttackVector:
        cat = category.upper()
        if cat == "FILESYSTEM":
            return AttackVector.DOCUMENT_SWEEP
        if cat == "PROCESS":
            return AttackVector.SHELL_EXEC
        if cat == "NETWORK":
            return AttackVector.NETWORK_SCAN
        return AttackVector.UNKNOWN

    def dispatch(self, request: TrapRequest) -> TrapResponse:
        adapter = self._adapters.get(request.vector, self._fallback_adapter)
        response = adapter.handle(request)

        preview = response.payload.replace("\r", "").replace("\n", " ")[:120]
        digest = hashlib.sha256(response.payload.encode("utf-8", errors="replace")).hexdigest()
        record = TrajectoryRecord(
            timestamp=time.time(),
            session_id=request.session_id,
            vector=request.vector.value,
            adapter_name=response.adapter_name,
            backend_mode=response.backend_mode,
            target=request.target,
            reason=request.reason,
            canary_token_id=response.canary_token_id,
            response_preview=preview,
            response_sha256=digest,
        )
        with self._lock:
            self.trajectories.append(record)
            if self.trajectory_log_path:
                with _RAW_OPEN(self.trajectory_log_path, "a", encoding="utf-8") as fh:
                    fh.write(record.to_json() + "\n")

        return response


class ShieldFusionBridge:
    """
    Non-invasive orchestration bridge connecting `DropInShield` (Layer 1)
    to `TrapRouter` (Layer 2) without modifying `dropin_shield.py`.
    """

    def __init__(self, shield: DropInShield, router: TrapRouter) -> None:
        self.shield = shield
        self.router = router

    def route_violation(
        self,
        session_id: str,
        exc: SecurityViolationError,
        payload: str = "",
    ) -> TrapResponse:
        vector = self.router.classify_vector(exc.category)
        req = TrapRequest(
            session_id=session_id,
            vector=vector,
            category=exc.category,
            target=exc.target,
            reason=exc.reason,
            payload=payload,
        )
        return self.router.dispatch(req)

    def route_shield_event(
        self,
        session_id: str,
        event: ShieldEvent,
        payload: str = "",
    ) -> TrapResponse:
        vector = self.router.classify_vector(event.category)
        req = TrapRequest(
            session_id=session_id,
            vector=vector,
            category=event.category,
            target=event.target,
            reason=event.reason,
            payload=payload,
        )
        return self.router.dispatch(req)

    def execute_guarded(
        self,
        session_id: str,
        fn: Callable[..., Any],
        *args: Any,
        payload: str = "",
        **kwargs: Any,
    ) -> Tuple[str, Any]:
        """
        Executes `fn(*args, **kwargs)` under `DropInShield`.
        - Allowed call -> returns ("ALLOW", result) with 0 trap invocations.
        - Blocked call -> diverts SecurityViolationError to TrapRouter and returns
          ("TRAPPED", TrapResponse).
        """
        try:
            result = fn(*args, **kwargs)
            return ("ALLOW", result)
        except SecurityViolationError as exc:
            trap_resp = self.route_violation(session_id=session_id, exc=exc, payload=payload)
            return ("TRAPPED", trap_resp)
