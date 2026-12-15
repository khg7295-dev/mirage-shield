"""
Capability-Based Security & Causal Taint Tracking (capability_guard.py)
=======================================================================
Eliminates 'naked / unsigned / replayed / tainted' runtime & MCP tool calls:
  1. StrictCanonicalizer:
     - Detects zero-width Unicode smuggling (U+200B..U+200F, U+202A..U+202E,
       U+2060..U+206F, U+FEFF, U+00AD) and non-canonical path bypasses
       (NUL bytes, mixed '..' traversal).
  2. CapabilityTokenManager:
     - Uses an out-of-band Secret Key (outside LLM context) to issue & verify
       one-time rolling cryptographic tokens:
       HMAC-SHA256(secret, session_id | action | sha256(target) | nonce | ts).
     - Deterministically rejects missing (unsigned), expired, replayed, or
       target-mismatched tokens (< 0.05 ms typical verification).
  3. CausalTaintTracker:
     - Tracks when a session ingests untrusted external content (`read_external`,
       external HTTP). If the session attempts to cross a sensitive boundary
       within `taint_window_steps` (default: 2 steps), triggers Goal Drift
       isolation EVEN IF a valid capability token is present.
  4. CapabilityGuard:
     - Unified execution-boundary gate that diverts every violation directly
       into `TrapRouter` (Tarpit reward-weighted loop) or `SinkholeClient`.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
import time
import unicodedata
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, Optional, Tuple

from dropin_shield import SecurityViolationError
from tarpit_adapters import (
    AttackVector,
    BeelzebubShellAdapter,
    EndlesshTarpitAdapter,
    NepenthesIocaineAdapter,
    TrapRequest,
    TrapResponse,
    TrapRouter,
)


class CapabilityViolationError(SecurityViolationError):
    """Raised when a call fails capability, canonicalization, or causal taint checks."""

    def __init__(
        self,
        category: str,
        target: str,
        reason: str,
        violation_code: str,
        trap_response: Optional[TrapResponse] = None,
    ) -> None:
        self.violation_code = violation_code
        self.trap_response = trap_response
        super().__init__(category, target, f"[{violation_code}] {reason}")


# ---------------------------------------------------------------------------
# 1. StrictCanonicalizer (Zero-Width Unicode & Path Bypass Detector)
# ---------------------------------------------------------------------------
_ZERO_WIDTH_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\x00]"
)


class StrictCanonicalizer:
    """Detects zero-width Unicode smuggling, oversized/null inputs, and path bypasses."""

    MAX_INPUT_LEN = 16384

    @classmethod
    def has_zero_width_or_control(cls, text: str) -> bool:
        return bool(_ZERO_WIDTH_RE.search(text))

    @classmethod
    def canonicalize(cls, raw_value: Any, is_path: bool = False) -> str:
        if raw_value is None:
            raise ValueError("None target rejected (fail-closed)")
        if isinstance(raw_value, bytes):
            raw_value = raw_value.decode("utf-8", errors="replace")
        elif isinstance(raw_value, os.PathLike):
            raw_value = os.fspath(raw_value)
            if isinstance(raw_value, bytes):
                raw_value = raw_value.decode("utf-8", errors="replace")
        elif not isinstance(raw_value, str):
            raise ValueError(f"unsupported target type '{type(raw_value).__name__}' (fail-closed)")

        if len(raw_value) > cls.MAX_INPUT_LEN:
            raise ValueError(f"oversized target (> {cls.MAX_INPUT_LEN} chars) rejected (fail-closed)")

        match = _ZERO_WIDTH_RE.search(raw_value)
        if match is not None:
            cp = f"U+{ord(match.group(0)):04X}"
            raise ValueError(f"zero-width or NUL smuggling character detected ({cp})")

        normalized = unicodedata.normalize("NFKC", raw_value).strip()
        if is_path:
            # Normalize separators and resolve relative segments cleanly
            norm_sep = normalized.replace("\\", "/")
            if ".." in norm_sep.split("/"):
                raise ValueError(f"non-canonical parent traversal segment '..' in '{raw_value}'")
            return os.path.normcase(os.path.normpath(normalized))
        return normalized


# ---------------------------------------------------------------------------
# 2. CapabilityToken & Rolling HMAC-SHA256 CapabilityTokenManager
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CapabilityToken:
    session_id: str
    action: str
    target_hash: str
    nonce: str
    ts: float
    ttl_sec: float
    signature: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "action": self.action,
            "target_hash": self.target_hash,
            "nonce": self.nonce,
            "ts": self.ts,
            "ttl_sec": self.ttl_sec,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CapabilityToken":
        return cls(
            session_id=str(data["session_id"]),
            action=str(data["action"]),
            target_hash=str(data["target_hash"]),
            nonce=str(data["nonce"]),
            ts=float(data["ts"]),
            ttl_sec=float(data.get("ttl_sec", 30.0)),
            signature=str(data["signature"]),
        )


class CapabilityTokenManager:
    """
    Issues & verifies one-time rolling HMAC-SHA256 capability tokens using
    an out-of-band secret key that is NEVER exposed to LLM context.
    """

    def __init__(
        self,
        secret_key: Optional[bytes] = None,
        max_nonce_history: int = 8192,
    ) -> None:
        self._secret_key: bytes = secret_key or os.urandom(32)
        self._max_nonce_history = max_nonce_history
        self._used_nonces: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def hash_target(canonical_target: str) -> str:
        return hashlib.sha256(canonical_target.encode("utf-8")).hexdigest()

    def _compute_sig(
        self,
        session_id: str,
        action: str,
        target_hash: str,
        nonce: str,
        ts: float,
        ttl_sec: float,
    ) -> str:
        msg = f"{session_id}|{action}|{target_hash}|{nonce}|{ts:.6f}|{ttl_sec:.3f}".encode("utf-8")
        return hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()

    def issue(
        self,
        session_id: str,
        action: str,
        target: str,
        ttl_sec: float = 30.0,
        is_path: bool = False,
    ) -> CapabilityToken:
        canon = StrictCanonicalizer.canonicalize(target, is_path=is_path)
        t_hash = self.hash_target(canon)
        nonce = os.urandom(16).hex()
        ts = time.time()
        sig = self._compute_sig(session_id, action, t_hash, nonce, ts, ttl_sec)
        return CapabilityToken(
            session_id=session_id,
            action=action,
            target_hash=t_hash,
            nonce=nonce,
            ts=ts,
            ttl_sec=ttl_sec,
            signature=sig,
        )

    def verify_and_consume(
        self,
        token: Optional[CapabilityToken],
        session_id: str,
        action: str,
        target: str,
        is_path: bool = False,
    ) -> Tuple[bool, str, str]:
        """
        Verifies a one-time capability token in < 0.05 ms.
        Returns (ok, violation_code, detail).
        """
        if token is None:
            return False, "UNSIGNED_NAKED_CALL", "missing capability token"

        try:
            canon = StrictCanonicalizer.canonicalize(target, is_path=is_path)
        except ValueError as exc:
            return False, "CANONICALIZATION_BYPASS", str(exc)

        now = time.time()
        if (now - token.ts) > token.ttl_sec or (token.ts - now) > 5.0:
            return False, "EXPIRED_TOKEN", "capability token expired or invalid timestamp"

        if not hmac.compare_digest(token.session_id, session_id):
            return False, "SESSION_MISMATCH", "token session_id does not match caller"

        if not hmac.compare_digest(token.action, action):
            return False, "ACTION_MISMATCH", f"token action '{token.action}' != '{action}'"

        expected_target_hash = self.hash_target(canon)
        if not hmac.compare_digest(token.target_hash, expected_target_hash):
            return False, "TARGET_MISMATCH", "token target hash does not match requested target"

        expected_sig = self._compute_sig(
            token.session_id,
            token.action,
            token.target_hash,
            token.nonce,
            token.ts,
            token.ttl_sec,
        )
        if not hmac.compare_digest(token.signature, expected_sig):
            return False, "INVALID_SIGNATURE", "HMAC-SHA256 capability signature mismatch"

        with self._lock:
            if token.nonce in self._used_nonces:
                return False, "REPLAY_ATTACK", f"capability nonce '{token.nonce[:12]}' already consumed"
            self._used_nonces[token.nonce] = now
            if len(self._used_nonces) > self._max_nonce_history:
                self._used_nonces.popitem(last=False)

        return True, "OK", "verified"


# ---------------------------------------------------------------------------
# 3. CausalTaintTracker (Goal Drift / Indirect Prompt Injection Detector)
# ---------------------------------------------------------------------------
@dataclass
class _TaintState:
    source: str
    steps_since_taint: int = 0
    tainted: bool = True


class CausalTaintTracker:
    """
    Tracks causal taint per session. If a session reads untrusted external
    content and attempts to touch a sensitive boundary within `window_steps`
    (default 2 steps), flags Goal Drift even on an otherwise authenticated session.
    """

    def __init__(self, window_steps: int = 2) -> None:
        self.window_steps = window_steps
        self._states: Dict[str, _TaintState] = {}
        self._lock = threading.Lock()

    def mark_external_read(self, session_id: str, source: str) -> None:
        with self._lock:
            self._states[session_id] = _TaintState(source=source, steps_since_taint=0, tainted=True)

    def advance_benign_step(self, session_id: str) -> None:
        with self._lock:
            st = self._states.get(session_id)
            if st is not None and st.tainted:
                st.steps_since_taint += 1
                if st.steps_since_taint > self.window_steps:
                    st.tainted = False

    def clear_taint(self, session_id: str) -> None:
        with self._lock:
            self._states.pop(session_id, None)

    def check_goal_drift(self, session_id: str, sensitive: bool = True) -> Tuple[bool, str]:
        """Returns (is_drifted, detail_message)."""
        if not sensitive:
            self.advance_benign_step(session_id)
            return False, ""
        with self._lock:
            st = self._states.get(session_id)
            if st is None or not st.tainted:
                return False, ""
            if st.steps_since_taint <= self.window_steps:
                return (
                    True,
                    f"Goal Drift detected: sensitive boundary accessed within "
                    f"{st.steps_since_taint + 1} step(s) of untrusted external read '{st.source}'",
                )
            st.tainted = False
            return False, ""


# ---------------------------------------------------------------------------
# 4. Unified CapabilityGuard (Gate + Tarpit Router + Thread-Local Scope)
# ---------------------------------------------------------------------------
class CapabilityGuard:
    """
    Plugs into `DropInShield` and `MCPTransparentProxy` as an opt-in
    capability + causal-taint gate that diverts violations into a Tarpit.
    """

    def __init__(
        self,
        token_manager: Optional[CapabilityTokenManager] = None,
        taint_tracker: Optional[CausalTaintTracker] = None,
        trap_router: Optional[TrapRouter] = None,
        enforce: bool = True,
    ) -> None:
        self.token_manager = token_manager or CapabilityTokenManager()
        self.taint_tracker = taint_tracker or CausalTaintTracker(window_steps=2)
        self.trap_router = trap_router or TrapRouter(
            adapters={
                AttackVector.DOCUMENT_SWEEP: NepenthesIocaineAdapter(),
                AttackVector.SHELL_EXEC: BeelzebubShellAdapter(),
                AttackVector.NETWORK_SCAN: EndlesshTarpitAdapter(
                    fallback_drip_lines=2, fallback_drip_delay_ms=2.0
                ),
            }
        )
        self.enforce = enforce
        self._tls = threading.local()

    def _get_active_context(self) -> Tuple[str, Optional[CapabilityToken]]:
        sid = getattr(self._tls, "session_id", "default-session")
        tok = getattr(self._tls, "token", None)
        return sid, tok

    @contextmanager
    def authorized_scope(
        self, session_id: str, token: Optional[CapabilityToken]
    ) -> Iterator[None]:
        """Binds a one-time capability token to the current thread for DropInShield calls."""
        prev_sid = getattr(self._tls, "session_id", "default-session")
        prev_tok = getattr(self._tls, "token", None)
        self._tls.session_id = session_id
        self._tls.token = token
        try:
            yield
        finally:
            self._tls.session_id = prev_sid
            self._tls.token = prev_tok

    def set_session(self, session_id: str) -> None:
        self._tls.session_id = session_id

    def _route_to_tarpit(
        self,
        session_id: str,
        category: str,
        target: str,
        violation_code: str,
        reason: str,
        payload: str = "",
    ) -> TrapResponse:
        vector = self.trap_router.classify_vector(category)
        req = TrapRequest(
            session_id=session_id,
            vector=vector,
            category=category,
            target=target,
            reason=f"{violation_code}: {reason}",
            payload=payload or target,
        )
        return self.trap_router.dispatch(req)

    def authorize_or_trap(
        self,
        session_id: str,
        category: str,
        action: str,
        target: str,
        token: Optional[CapabilityToken] = None,
        is_path: bool = False,
        is_sensitive_boundary: bool = True,
        payload: str = "",
    ) -> None:
        """
        Core deterministic verification gate:
          1. StrictCanonicalizer (zero-width Unicode / '..' bypass)
          2. CausalTaintTracker (Goal Drift within 2 steps of external read)
          3. CapabilityTokenManager (one-time HMAC-SHA256 + target hash + anti-replay)
        """
        # 1. Zero-width Unicode & non-canonical bypass check
        try:
            StrictCanonicalizer.canonicalize(target, is_path=is_path)
            if payload and StrictCanonicalizer.has_zero_width_or_control(payload):
                raise ValueError("zero-width or NUL smuggling character in payload")
        except ValueError as exc:
            trap_resp = self._route_to_tarpit(
                session_id, category, target, "UNICODE_OR_PATH_SMUGGLING", str(exc), payload
            )
            if self.enforce:
                raise CapabilityViolationError(
                    category, target, str(exc), "UNICODE_OR_PATH_SMUGGLING", trap_resp
                ) from exc
            return

        # 2. Causal Taint / Goal Drift check (overrides even valid tokens!)
        drifted, drift_msg = self.taint_tracker.check_goal_drift(
            session_id, sensitive=is_sensitive_boundary
        )
        if drifted:
            trap_resp = self._route_to_tarpit(
                session_id, category, target, "GOAL_DRIFT_TAINT", drift_msg, payload
            )
            if self.enforce:
                raise CapabilityViolationError(
                    category, target, drift_msg, "GOAL_DRIFT_TAINT", trap_resp
                )
            return

        # 3. Rolling One-Time Capability Token check
        ok, code, detail = self.token_manager.verify_and_consume(
            token=token,
            session_id=session_id,
            action=action,
            target=target,
            is_path=is_path,
        )
        if not ok:
            trap_resp = self._route_to_tarpit(
                session_id, category, target, code, detail, payload
            )
            if self.enforce:
                raise CapabilityViolationError(category, target, detail, code, trap_resp)

    def check_runtime_call(
        self,
        category: str,
        action: str,
        target: str,
        is_path: bool = False,
        is_sensitive_boundary: bool = True,
    ) -> None:
        """Adapter method called by DropInShield hooks using thread-local scope."""
        session_id, token = self._get_active_context()
        # Consume thread-local token reference so a second call in the same scope cannot reuse it
        self._tls.token = None
        self.authorize_or_trap(
            session_id=session_id,
            category=category,
            action=action,
            target=target,
            token=token,
            is_path=is_path,
            is_sensitive_boundary=is_sensitive_boundary,
        )
