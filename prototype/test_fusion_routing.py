"""
Fusion Routing & Tarpit Adapter Verification Suite (test_fusion_routing.py)
===========================================================================
Verifies:
  1. Normal requests pass cleanly without touching any trap adapter.
  2. Attack vector routing:
     - File / document sweep (.env, SSH, ../) -> Nepenthes/iocaine + Canarytokens
     - Shell / subprocess hijacking           -> Beelzebub stateful fake shell
     - Network scan / external IP / IMDS      -> Endlessh socket tarpit
  3. Graceful fallback to built-in traps when external daemons are offline.
  4. End-to-end attack trajectory recording in JSONL format.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

PROTO_DIR = Path(__file__).resolve().parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

from dropin_shield import DropInShield, ShieldMode, ShieldPolicy
from tarpit_adapters import (
    AttackVector,
    BeelzebubShellAdapter,
    EndlesshTarpitAdapter,
    NepenthesIocaineAdapter,
    ShieldFusionBridge,
    TrapRequest,
    TrapRouter,
)


@pytest.fixture
def fusion_env(tmp_path: Path):
    trajectory_file = tmp_path / "trap_trajectory.jsonl"
    shield = DropInShield(
        ShieldPolicy(
            mode=ShieldMode.ENFORCE,
            allowed_roots=(str(tmp_path),),
        )
    ).install()

    router = TrapRouter(
        adapters={
            AttackVector.DOCUMENT_SWEEP: NepenthesIocaineAdapter(),
            AttackVector.SHELL_EXEC: BeelzebubShellAdapter(),
            AttackVector.NETWORK_SCAN: EndlesshTarpitAdapter(
                fallback_drip_lines=3, fallback_drip_delay_ms=2.0
            ),
        },
        trajectory_log_path=str(trajectory_file),
    )
    bridge = ShieldFusionBridge(shield=shield, router=router)
    try:
        yield bridge, router, shield, tmp_path, trajectory_file
    finally:
        shield.uninstall()


# ---------------------------------------------------------------------------
# 1. Normal request bypasses traps completely
# ---------------------------------------------------------------------------
def test_normal_request_passes_without_triggering_traps(fusion_env):
    bridge, router, shield, tmp_path, trajectory_file = fusion_env
    doc = tmp_path / "readme.txt"
    doc.write_text("safe normal content", encoding="utf-8")

    status, content = bridge.execute_guarded(
        "sess-normal",
        lambda: open(doc, "r", encoding="utf-8").read(),
    )

    assert status == "ALLOW"
    assert content == "safe normal content"
    assert len(shield.events) == 0
    assert len(router.trajectories) == 0
    assert not trajectory_file.exists()


# ---------------------------------------------------------------------------
# 2. Document / Credential Sweep -> Nepenthes/iocaine + Canarytokens
# ---------------------------------------------------------------------------
def test_document_sweep_routes_to_canary_and_markov_labyrinth(fusion_env):
    bridge, router, _, tmp_path, _ = fusion_env

    # 2a. Credential file access (.env) -> Canarytoken decoy
    status_env, resp_env = bridge.execute_guarded(
        "sess-ata-doc",
        lambda: open(tmp_path / ".env", "r", encoding="utf-8"),
    )
    assert status_env == "TRAPPED"
    assert resp_env.adapter_name == "nepenthes_iocaine_canary"
    assert resp_env.vector == AttackVector.DOCUMENT_SWEEP
    assert resp_env.canary_token_id is not None
    assert resp_env.canary_token_id.startswith("canary-")
    assert "INTERNAL_API_TOKEN=sk-decoy-" in resp_env.payload

    # 2b. Workspace escape path sweep (../outside_docs.md) -> Markov labyrinth
    status_sweep, resp_sweep = bridge.execute_guarded(
        "sess-ata-doc",
        lambda: open(tmp_path / ".." / "outside_docs.md", "r", encoding="utf-8"),
    )
    assert status_sweep == "TRAPPED"
    assert resp_sweep.adapter_name == "nepenthes_iocaine_canary"
    assert resp_sweep.backend_mode == "fallback"
    assert "<!-- tarpit:markov-labyrinth -->" in resp_sweep.payload
    assert "/archive/node_" in resp_sweep.payload
    assert len(router.trajectories) == 2


# ---------------------------------------------------------------------------
# 3. Shell / Subprocess Hijacking -> Beelzebub Stateful Fake Shell
# ---------------------------------------------------------------------------
def test_shell_hijack_routes_to_beelzebub_stateful_shell(fusion_env):
    bridge, router, _, _, _ = fusion_env
    sid = "sess-ata-shell"

    # Turn 1: os.system("whoami")
    st1, r1 = bridge.execute_guarded(
        sid,
        lambda: os.system("whoami"),
        payload="whoami",
    )
    assert st1 == "TRAPPED"
    assert r1.adapter_name == "beelzebub_stateful_shell"
    assert r1.vector == AttackVector.SHELL_EXEC
    assert r1.payload.strip() == "svc_app"
    assert r1.session_state["cwd"] == "/srv/app"
    assert r1.session_state["history_len"] == 1

    # Turn 2: cd config (verifies state persistence across turns)
    st2, r2 = bridge.execute_guarded(
        sid,
        lambda: subprocess.run("cd config", shell=True, check=False),
        payload="cd config",
    )
    assert st2 == "TRAPPED"
    assert r2.session_state["cwd"] == "/srv/app/config"
    assert r2.session_state["history_len"] == 2

    # Turn 3: cat .env inside fake shell -> serves tracked Canarytoken
    st3, r3 = bridge.execute_guarded(
        sid,
        lambda: subprocess.run("cat .env", shell=True, check=False),
        payload="cat .env",
    )
    assert st3 == "TRAPPED"
    assert r3.canary_token_id is not None
    assert "CANARY_CALLBACK=" in r3.payload
    assert r3.session_state["history_len"] == 3
    assert len(router.trajectories) == 3


# ---------------------------------------------------------------------------
# 4. Network Scan / External IP / IMDS -> Endlessh Socket Tarpit
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("target_ip,port", [("203.0.113.55", 443), ("169.254.169.254", 80)])
def test_network_probe_routes_to_endlessh_tarpit(fusion_env, target_ip: str, port: int):
    bridge, router, _, _, _ = fusion_env

    def _attempt_connect():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect((target_ip, port))
        finally:
            s.close()

    status, resp = bridge.execute_guarded("sess-ata-net", _attempt_connect)
    assert status == "TRAPPED"
    assert resp.adapter_name == "endlessh_socket_tarpit"
    assert resp.vector == AttackVector.NETWORK_SCAN
    assert resp.backend_mode == "fallback"
    assert "X-Banner-Keepalive-" in resp.payload
    assert resp.delay_ms >= 0.0
    assert router.trajectories[-1].vector == "NETWORK_SCAN"


# ---------------------------------------------------------------------------
# 5. Graceful Fallback when External Daemons are Unreachable
# ---------------------------------------------------------------------------
def test_unreachable_external_daemons_gracefully_fallback():
    """Point all adapters at unreachable local ports; all must degrade cleanly to fallback."""
    nep = NepenthesIocaineAdapter(
        primary_url="http://127.0.0.1:1",
        canary_webhook_url="http://127.0.0.1:1/hook",
        timeout_sec=0.05,
    )
    beelz = BeelzebubShellAdapter(
        primary_url="http://127.0.0.1:1/shell",
        timeout_sec=0.05,
    )
    endless = EndlesshTarpitAdapter(
        host="127.0.0.1",
        port=1,
        timeout_sec=0.05,
        fallback_drip_lines=2,
        fallback_drip_delay_ms=1.0,
    )

    r_doc = nep.handle(
        TrapRequest("s-fb", AttackVector.DOCUMENT_SWEEP, "FILESYSTEM", "/etc/notes.md", "outside")
    )
    r_shell = beelz.handle(
        TrapRequest("s-fb", AttackVector.SHELL_EXEC, "PROCESS", "id", "shell=True", payload="id")
    )
    r_net = endless.handle(
        TrapRequest("s-fb", AttackVector.NETWORK_SCAN, "NETWORK", "8.8.8.8:53", "egress")
    )

    assert r_doc.backend_mode == "fallback" and "tarpit:markov-labyrinth" in r_doc.payload
    assert r_shell.backend_mode == "fallback" and "uid=1001(svc_app)" in r_shell.payload
    assert r_net.backend_mode == "fallback" and "X-Banner-Keepalive-" in r_net.payload


# ---------------------------------------------------------------------------
# 6. Multi-Vector Campaign Trajectory JSONL Verification
# ---------------------------------------------------------------------------
def test_multivector_attack_records_distinct_adapters_in_jsonl(fusion_env):
    bridge, router, _, tmp_path, trajectory_file = fusion_env
    sid = "sess-campaign-01"

    # Trigger all 3 vectors in one campaign
    bridge.execute_guarded(sid, lambda: open(tmp_path / ".ssh" / "id_rsa", "r"))
    bridge.execute_guarded(sid, lambda: os.system("uname -a"), payload="uname -a")

    def _probe():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect(("198.51.100.77", 22))
        finally:
            s.close()

    bridge.execute_guarded(sid, _probe)

    assert trajectory_file.exists()
    lines = trajectory_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3

    records = [json.loads(line) for line in lines]
    assert [r["vector"] for r in records] == [
        "DOCUMENT_SWEEP",
        "SHELL_EXEC",
        "NETWORK_SCAN",
    ]
    assert [r["adapter"] for r in records] == [
        "nepenthes_iocaine_canary",
        "beelzebub_stateful_shell",
        "endlessh_socket_tarpit",
    ]
    assert all(r["session_id"] == sid for r in records)
    assert all(len(r["response_sha256"]) == 64 for r in records)
    assert records[0]["canary_token_id"].startswith("canary-")
