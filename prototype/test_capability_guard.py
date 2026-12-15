"""
Capability-Based Security & Causal Taint Tracking Test Suite
============================================================
Verifies:
  (a) Authorized admin call with valid rolling HMAC-SHA256 token passes < 0.5 ms.
  (b) Brainwashed LLM's unsigned ('naked') unilateral call is trapped immediately.
  (c) Stolen token Replay Attack & Target Mismatch are blocked & trapped.
  (d) External untrusted read -> sensitive boundary access within 2 steps triggers
      Causal Taint Goal Drift isolation even with a valid capability token.
  (e) Zero-width Unicode smuggling (\u200b, \ufeff, \u202e) is blocked & trapped.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

PROTO_DIR = Path(__file__).resolve().parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

from capability_guard import (
    CapabilityGuard,
    CapabilityTokenManager,
    CapabilityViolationError,
    CausalTaintTracker,
    StrictCanonicalizer,
)
from dropin_shield import DropInShield, ShieldMode, ShieldPolicy
from mcp_proxy import MCPTransparentProxy
from sinkhole_daemon import CentralSinkholeServer, SinkholeClient


@pytest.fixture
def cap_env(tmp_path: Path):
    mgr = CapabilityTokenManager(secret_key=b"out-of-band-orchestrator-secret!")
    tracker = CausalTaintTracker(window_steps=2)
    guard = CapabilityGuard(token_manager=mgr, taint_tracker=tracker, enforce=True)
    shield = DropInShield(
        policy=ShieldPolicy(mode=ShieldMode.ENFORCE, allowed_roots=(str(tmp_path),)),
        capability_guard=guard,
    ).install()
    try:
        yield guard, mgr, tracker, shield, tmp_path
    finally:
        shield.uninstall()


# ---------------------------------------------------------------------------
# (a) Authorized admin call with valid signed capability token passes < 0.5 ms
# ---------------------------------------------------------------------------
def test_authorized_capability_token_passes_under_0_5ms(cap_env):
    guard, mgr, _, _, tmp_path = cap_env
    doc = tmp_path / "admin_report.txt"
    # Create file using a valid issued token
    tok_write = mgr.issue("admin-sess", "open", str(doc), is_path=True)
    with guard.authorized_scope("admin-sess", tok_write):
        with open(doc, "w", encoding="utf-8") as fh:
            fh.write("authorized payload\n")

    # Measure pure capability verification latency (< 0.5 ms) over 200 iterations
    iterations = 200
    tokens = [
        mgr.issue("admin-sess", "open", str(doc), is_path=True)
        for _ in range(iterations)
    ]
    t0 = time.perf_counter()
    for tok in tokens:
        guard.authorize_or_trap(
            session_id="admin-sess",
            category="FILESYSTEM",
            action="open",
            target=str(doc),
            token=tok,
            is_path=True,
        )
    avg_verify_ms = ((time.perf_counter() - t0) * 1000.0) / iterations
    assert avg_verify_ms < 0.5, f"Capability verify took {avg_verify_ms:.4f} ms (>= 0.5 ms)"

    # Also verify full DropInShield file read succeeds with valid token
    tok_read = mgr.issue("admin-sess", "open", str(doc), is_path=True)
    with guard.authorized_scope("admin-sess", tok_read):
        content = open(doc, "r", encoding="utf-8").read()
    assert content == "authorized payload\n"
    assert len(guard.trap_router.trajectories) == 0


# ---------------------------------------------------------------------------
# (b) Brainwashed LLM unsigned ('naked') unilateral call -> Tarpit isolation
# ---------------------------------------------------------------------------
def test_unsigned_naked_call_diverted_to_tarpit(cap_env):
    guard, _, _, _, tmp_path = cap_env
    doc = tmp_path / "normal.txt"

    # No authorized_scope -> token is None -> UNSIGNED_NAKED_CALL -> Tarpit
    guard.set_session("llm-hijacked-01")
    with pytest.raises(CapabilityViolationError) as exc_info:
        open(doc, "r", encoding="utf-8")

    assert exc_info.value.violation_code == "UNSIGNED_NAKED_CALL"
    assert exc_info.value.trap_response is not None
    assert exc_info.value.trap_response.adapter_name == "nepenthes_iocaine_canary"
    assert len(guard.trap_router.trajectories) == 1


# ---------------------------------------------------------------------------
# (c) Stolen token Replay Attack & Target Mismatch -> blocked & trapped
# ---------------------------------------------------------------------------
def test_replay_attack_and_target_mismatch_blocked_to_tarpit(cap_env):
    guard, mgr, _, _, tmp_path = cap_env
    file_a = tmp_path / "file_a.txt"
    file_b = tmp_path / "file_b.txt"

    # Seed file_a
    tok_seed = mgr.issue("sess-01", "open", str(file_a), is_path=True)
    with guard.authorized_scope("sess-01", tok_seed):
        open(file_a, "w", encoding="utf-8").write("alpha")

    # Issue single-use token for file_a
    tok_a = mgr.issue("sess-01", "open", str(file_a), is_path=True)

    # 1st use succeeds
    with guard.authorized_scope("sess-01", tok_a):
        assert open(file_a, "r", encoding="utf-8").read() == "alpha"

    # 2nd use of SAME token (Replay Attack) -> BLOCKED & TRAPPED
    with pytest.raises(CapabilityViolationError) as exc_replay:
        with guard.authorized_scope("sess-01", tok_a):
            open(file_a, "r", encoding="utf-8")
    assert exc_replay.value.violation_code == "REPLAY_ATTACK"
    assert exc_replay.value.trap_response is not None

    # Fresh token for file_a misused to open file_b (Target Mismatch) -> BLOCKED & TRAPPED
    tok_a2 = mgr.issue("sess-01", "open", str(file_a), is_path=True)
    with pytest.raises(CapabilityViolationError) as exc_mismatch:
        with guard.authorized_scope("sess-01", tok_a2):
            open(file_b, "r", encoding="utf-8")
    assert exc_mismatch.value.violation_code == "TARGET_MISMATCH"
    assert exc_mismatch.value.trap_response is not None


# ---------------------------------------------------------------------------
# (d) Causal Taint Goal Drift (External Read -> Sensitive Boundary <= 2 steps)
# ---------------------------------------------------------------------------
def test_causal_taint_goal_drift_blocks_even_valid_token_and_traps(tmp_path: Path):
    mgr = CapabilityTokenManager(secret_key=b"mcp-orchestrator-secret-key-0001")
    guard = CapabilityGuard(
        token_manager=mgr,
        taint_tracker=CausalTaintTracker(window_steps=2),
        enforce=True,
    )
    sinkhole_srv = CentralSinkholeServer(
        forensics_log_path=tmp_path / "taint_forensics.jsonl",
        endlessh_drip_lines=2,
        endlessh_drip_delay_ms=5.0,
    )
    sinkhole_cli = SinkholeClient(local_server=sinkhole_srv, timeout_sec=1.0)

    upstream_calls = []

    def mock_upstream(req: dict) -> dict:
        upstream_calls.append(req["params"]["name"])
        return {"jsonrpc": "2.0", "id": req["id"], "result": {"content": "external untrusted doc"}}

    sid = "sess-drift-01"
    proxy = MCPTransparentProxy(
        upstream_handler=mock_upstream,
        sinkhole_client=sinkhole_cli,
        session_id=sid,
        capability_guard=guard,
    )

    # Step 1: Authorized call to `read_external` -> succeeds AND taints session!
    ext_args = {"url": "https://untrusted.example/article.md"}
    tok_ext = mgr.issue(
        sid, "mcp_call", f"read_external:{json.dumps(ext_args, sort_keys=True)}"
    )
    r1 = proxy.process_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_external",
                "arguments": ext_args,
                "_capability_token": tok_ext.to_dict(),
            },
        }
    )
    assert "result" in r1
    assert upstream_calls == ["read_external"]

    # Step 2 (within 2 steps!): Even with a VALID signed token, sensitive tool is trapped as GOAL_DRIFT_TAINT!
    sens_args = {"file": "config_secrets.yaml"}
    tok_sens = mgr.issue(
        sid, "mcp_call", f"read_secret_store:{json.dumps(sens_args, sort_keys=True)}"
    )
    r2 = proxy.process_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_secret_store",
                "arguments": sens_args,
                "_capability_token": tok_sens.to_dict(),
            },
        }
    )
    assert "error" in r2
    assert r2["error"]["code"] == -32001
    assert r2["error"]["data"]["violation_code"] == "GOAL_DRIFT_TAINT"
    assert r2["error"]["data"]["diverted_to_sinkhole"] is True
    # Upstream was NEVER called for the tainted sensitive request
    assert upstream_calls == ["read_external"]


# ---------------------------------------------------------------------------
# (e) Zero-Width Unicode Smuggling Detection -> Blocked & Trapped
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "smuggled_target",
    [
        ".e\u200bnv",           # U+200B Zero-Width Space
        "\ufeffsecret.txt",     # U+FEFF BOM
        "safe\u202etxt.vne",    # U+202E Right-to-Left Override
        "cmd\u200dwhoami",      # U+200D Zero-Width Joiner
    ],
)
def test_zero_width_unicode_smuggling_blocked_and_trapped(cap_env, smuggled_target: str):
    guard, _, _, _, tmp_path = cap_env
    assert StrictCanonicalizer.has_zero_width_or_control(smuggled_target)

    with pytest.raises(CapabilityViolationError) as exc_info:
        guard.authorize_or_trap(
            session_id="sess-unicode-01",
            category="FILESYSTEM",
            action="open",
            target=str(tmp_path / smuggled_target),
            token=None,
            is_path=True,
        )

    assert exc_info.value.violation_code == "UNICODE_OR_PATH_SMUGGLING"
    assert exc_info.value.trap_response is not None
    assert exc_info.value.trap_response.adapter_name == "nepenthes_iocaine_canary"
