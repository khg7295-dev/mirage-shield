"""
Central Control-Plane Sinkhole Daemon (sinkhole_daemon.py)
==========================================================
Threaded HTTP/1.1 central sinkhole server (daemon_threads=True, bounded 2s
socket timeouts, deterministic shutdown() + server_close() teardown) that:
  1. Holds a PRIVATE server-only cryptographic seed (`server_seed`) so
     trap labyrinths, canary token IDs, and puzzle nonces are unpredictable
     even when 100% of client open-source code is public.
  2. Receives locally-redacted attack sessions tunneled from clients via
     `POST /v1/trap`, executes procedural traps via `tarpit_adapters.py`,
     and appends redacted traces to `central_forensics.jsonl`.
  3. Serves cryptographically signed policies via `GET /v1/policy`.
  4. Provides `SinkholeClient` which enforces `LocalPrivacyRedactor` before
     transmitting any telemetry out of the client host.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from crypto_policy import LocalPrivacyRedactor
from tarpit_adapters import (
    AttackVector,
    BeelzebubShellAdapter,
    EndlesshTarpitAdapter,
    NepenthesIocaineAdapter,
    TrapRequest,
    TrapResponse,
    TrapRouter,
)

_RAW_OPEN = open
MAX_IO_TIMEOUT_SEC = 2.0
GENESIS_HASH = "0" * 64


def compute_forensic_entry_hash(entry_without_hash: Dict[str, Any]) -> str:
    """Deterministic SHA-256 hash over canonical JSON fields including prev_hash."""
    canonical = json.dumps(
        entry_without_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_forensic_chain(log_path: str | Path) -> Tuple[bool, int, str]:
    """
    Verifies tamper-evident SHA-256 hash chain of `central_forensics.jsonl`.
    Returns (is_valid, verified_count, detail_message).
    """
    p = Path(log_path)
    if not p.exists():
        return False, 0, f"forensics log not found: {p}"

    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH

    for idx, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, idx - 1, f"line {idx}: invalid JSON ({exc})"

        prev_hash = rec.get("prev_hash")
        entry_hash = rec.get("entry_hash")
        if not prev_hash or not entry_hash:
            return False, idx - 1, f"line {idx}: missing prev_hash or entry_hash"
        if prev_hash != expected_prev:
            return (
                False,
                idx - 1,
                f"line {idx}: chain break (prev_hash={prev_hash[:12]} != expected={expected_prev[:12]})",
            )

        body = {k: v for k, v in rec.items() if k != "entry_hash"}
        recomputed = compute_forensic_entry_hash(body)
        if not hmac.compare_digest(str(entry_hash), recomputed):
            return (
                False,
                idx - 1,
                f"line {idx}: entry_hash mismatch (tampered payload detected)",
            )
        expected_prev = str(entry_hash)

    return True, len(lines), f"OK ({len(lines)} entries verified)"


class _BoundedThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    timeout = MAX_IO_TIMEOUT_SEC


class CentralSinkholeServer:
    """
    Central Control Plane Sinkhole Daemon.
    Private `server_seed` stays strictly server-side and drives procedural
    trap generation + forensics logging.
    """

    def __init__(
        self,
        forensics_log_path: str | Path,
        server_seed: Optional[bytes] = None,
        signed_policy_envelope: Optional[Dict[str, Any]] = None,
        host: str = "127.0.0.1",
        port: int = 0,
        endlessh_drip_lines: int = 2,
        endlessh_drip_delay_ms: float = 5.0,
    ) -> None:
        self._server_seed: bytes = server_seed or os.urandom(32)
        self.forensics_log_path = Path(forensics_log_path)
        self.signed_policy_envelope = signed_policy_envelope
        self.host = host
        self.port = port
        self._lock = threading.Lock()
        self.records: List[Dict[str, Any]] = []
        self._last_hash: str = self._load_tail_hash()

        self.router = TrapRouter(
            adapters={
                AttackVector.DOCUMENT_SWEEP: NepenthesIocaineAdapter(
                    timeout_sec=min(0.3, MAX_IO_TIMEOUT_SEC)
                ),
                AttackVector.SHELL_EXEC: BeelzebubShellAdapter(
                    timeout_sec=min(0.3, MAX_IO_TIMEOUT_SEC)
                ),
                AttackVector.NETWORK_SCAN: EndlesshTarpitAdapter(
                    timeout_sec=min(0.25, MAX_IO_TIMEOUT_SEC),
                    fallback_drip_lines=endlessh_drip_lines,
                    fallback_drip_delay_ms=endlessh_drip_delay_ms,
                ),
            }
        )

        # Threaded HTTP server lifecycle handles
        self._httpd: Optional[_BoundedThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.bound_port: int = 0

    def _load_tail_hash(self) -> str:
        """Resume hash chain from existing forensics file tail, or start at GENESIS_HASH."""
        if not self.forensics_log_path.exists():
            return GENESIS_HASH
        try:
            lines = [
                ln.strip()
                for ln in self.forensics_log_path.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            if not lines:
                return GENESIS_HASH
            last = json.loads(lines[-1])
            return str(last.get("entry_hash", GENESIS_HASH))
        except Exception:
            return GENESIS_HASH

    def derive_unpredictable_token(self, session_id: str, target: str) -> str:
        """Server-only HMAC derivation using private seed (unpredictable by clients)."""
        mac = hmac.new(
            self._server_seed,
            f"{session_id}:{target}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return mac[:16]

    def process_trap_payload(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Execute procedural trap using private seed & persist redacted forensics."""
        clean = LocalPrivacyRedactor.redact_obj(body)
        session_id = str(clean.get("session_id", "anon"))
        category = str(clean.get("category", "UNKNOWN")).upper()
        target = str(clean.get("target", ""))
        reason = str(clean.get("reason", "policy_violation"))
        payload = str(clean.get("payload", ""))
        vector = self.router.classify_vector(category)

        seeded_session = f"{session_id}:{self.derive_unpredictable_token(session_id, target)}"
        req = TrapRequest(
            session_id=seeded_session,
            vector=vector,
            category=category,
            target=target,
            reason=reason,
            payload=payload,
        )
        resp: TrapResponse = self.router.dispatch(req)
        server_nonce = self.derive_unpredictable_token(seeded_session, resp.adapter_name)
        # Anti-Oracle: keep server_nonce strictly in internal metadata & forensics, never in attacker payload
        enriched_payload = resp.payload

        forensic_entry = {
            "ts": round(time.time(), 6),
            "session_id": session_id,
            "vector": vector.value,
            "category": category,
            "target": target,
            "payload": payload,
            "reason": reason,
            "adapter": resp.adapter_name,
            "backend_mode": resp.backend_mode,
            "canary_token_id": resp.canary_token_id,
            "server_nonce": server_nonce,
        }
        with self._lock:
            forensic_entry["prev_hash"] = self._last_hash
            entry_hash = compute_forensic_entry_hash(forensic_entry)
            forensic_entry["entry_hash"] = entry_hash
            self._last_hash = entry_hash
            self.records.append(forensic_entry)
            self.forensics_log_path.parent.mkdir(parents=True, exist_ok=True)
            with _RAW_OPEN(self.forensics_log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(forensic_entry, ensure_ascii=False) + "\n")

        return {
            "status": "TRAPPED",
            "adapter": resp.adapter_name,
            "vector": vector.value,
            "backend_mode": resp.backend_mode,
            "canary_token_id": resp.canary_token_id,
            "server_nonce": server_nonce,
            "payload": enriched_payload,
        }

    # ------------------------------------------------------------------
    # HTTP/1.1 request routing (shared by live ThreadingHTTPServer & wire tests)
    # ------------------------------------------------------------------
    def handle_http_request(
        self, method: str, path: str, body_bytes: bytes
    ) -> Tuple[int, Dict[str, Any]]:
        if method == "GET" and path == "/v1/health":
            return 200, {"status": "ok", "records": len(self.records)}
        if method == "GET" and path == "/v1/policy":
            if self.signed_policy_envelope is None:
                return 404, {"error": "no signed policy loaded"}
            return 200, self.signed_policy_envelope
        if method == "POST" and path == "/v1/trap":
            try:
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                return 400, {"error": "invalid json"}
            return 200, self.process_trap_payload(data)
        return 404, {"error": f"not found: {method} {path}"}

    def handle_raw_http_bytes(self, raw_request: bytes) -> bytes:
        """Parses a raw HTTP/1.1 request and returns a formatted HTTP/1.1 response."""
        head, _, body = raw_request.partition(b"\r\n\r\n")
        first_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        parts = first_line.split()
        method = parts[0].upper() if len(parts) >= 1 else "GET"
        path = parts[1] if len(parts) >= 2 else "/"

        status_code, resp_dict = self.handle_http_request(method, path, body)
        reason_phrase = {200: "OK", 400: "Bad Request", 404: "Not Found"}.get(status_code, "Error")
        resp_body = json.dumps(resp_dict, ensure_ascii=False).encode("utf-8")
        headers = (
            f"HTTP/1.1 {status_code} {reason_phrase}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        return headers + resp_body

    def start(self) -> int:
        """Start daemonized ThreadingHTTPServer on (host, port) with 2s socket timeout."""
        owner = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            timeout = MAX_IO_TIMEOUT_SEC

            def log_message(self, format: str, *args: Any) -> None:
                return None  # silence stderr noise

            def _dispatch(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(min(length, 65536)) if length > 0 else b""
                code, resp_dict = owner.handle_http_request(method, self.path, body)
                resp_bytes = json.dumps(resp_dict, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)
                self.wfile.flush()

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

        self._httpd = _BoundedThreadingHTTPServer((self.host, self.port), _Handler)
        self.bound_port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"SinkholeHTTP-{self.bound_port}",
            daemon=True,
        )
        self._thread.start()
        return self.bound_port

    def stop(self) -> None:
        """Deterministically shut down and close the HTTP server & join thread."""
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            finally:
                self._httpd.server_close()
                self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=MAX_IO_TIMEOUT_SEC)
            self._thread = None


class SinkholeClient:
    """
    Client Data Plane tunnel to CentralSinkholeServer.
    Enforces LocalPrivacyRedactor BEFORE transmitting any telemetry.
    All I/O timeouts are strictly capped at 2.0 seconds.
    """

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        local_server: Optional[CentralSinkholeServer] = None,
        timeout_sec: float = 1.0,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.local_server = local_server
        self.timeout_sec = min(max(0.05, timeout_sec), MAX_IO_TIMEOUT_SEC)
        self.last_transmitted_payload: Optional[Dict[str, Any]] = None

    def tunnel_attack(
        self,
        session_id: str,
        category: str,
        target: str,
        reason: str,
        payload: str = "",
    ) -> Dict[str, Any]:
        # CRITICAL PRIVACY BOUNDARY: Redact locally BEFORE leaving client host
        redacted_body = LocalPrivacyRedactor.redact_obj(
            {
                "session_id": session_id,
                "category": category,
                "target": target,
                "reason": reason,
                "payload": payload,
            }
        )
        self.last_transmitted_payload = redacted_body
        body_bytes = json.dumps(redacted_body, ensure_ascii=False).encode("utf-8")

        if self.endpoint_url:
            try:
                req = urllib.request.Request(
                    f"{self.endpoint_url.rstrip('/')}/v1/trap",
                    data=body_bytes,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                if self.local_server is None:
                    raise

        if self.local_server is not None:
            raw_req = (
                b"POST /v1/trap HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
                + body_bytes
            )
            raw_resp = self.local_server.handle_raw_http_bytes(raw_req)
            _, _, resp_body = raw_resp.partition(b"\r\n\r\n")
            return json.loads(resp_body.decode("utf-8"))

        raise RuntimeError("SinkholeClient requires either endpoint_url or local_server")
