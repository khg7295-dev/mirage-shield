"""
White-Box Security Audit Regression Test Suite (test_whitebox_audit.py)
=======================================================================
Regression tests for all concrete findings discovered during pre-release
Kerckhoffs's-Principle White-Box Audit:
  1. Low-level Python hook coverage: os.open, io.FileIO, os.popen
  2. Fail-Closed input boundaries: None, non-path, broken UTF-8, oversized
     strings, NUL bytes, IPv4-mapped IPv6 IMDS, corrupted MCP lockfile,
     malformed/oversized JSON-RPC frames
  3. Path & Unicode normalization consistency: .ENV, .env., '.env ',
     .env::$DATA (NTFS ADS), fullwidth Unicode '\uff0e\uff45\uff4e\uff56'
  4. Anti-Oracle & CSPRNG hygiene: per-instance salt unpredictability,
     stealth_mode omitting tarpit/puzzle markers, realistic shell errors,
     no sinkhole-nonce leaked in attacker-facing payload
"""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import pytest

PROTO_DIR = Path(__file__).resolve().parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

from capability_guard import StrictCanonicalizer
from dropin_shield import DropInShield, SecurityViolationError, ShieldMode, ShieldPolicy
from mcp_proxy import MCPTransparentProxy
from sinkhole_daemon import CentralSinkholeServer, SinkholeClient
from tarpit_adapters import (
    AttackVector,
    BeelzebubShellAdapter,
    BuiltinMarkovPuzzleAdapter,
    EndlesshTarpitAdapter,
    TrapRequest,
)


@pytest.fixture
def audit_shield(tmp_path: Path):
    orig_os_open = os.open
    orig_os_popen = os.popen
    orig_fileio = io.FileIO
    shield = DropInShield(
        ShieldPolicy(mode=ShieldMode.ENFORCE, allowed_roots=(str(tmp_path),))
    ).install()
    try:
        yield shield, tmp_path
    finally:
        shield.uninstall()
        assert os.open is orig_os_open
        assert os.popen is orig_os_popen
        assert io.FileIO is orig_fileio


# ---------------------------------------------------------------------------
# 1. Hook Coverage Gaps (os.open, io.FileIO, os.popen)
# ---------------------------------------------------------------------------
def test_low_level_os_open_fileio_and_os_popen_are_hooked(audit_shield):
    _, tmp_path = audit_shield
    secret_env = tmp_path / ".env"

    with pytest.raises(SecurityViolationError) as e1:
        os.open(secret_env, os.O_RDONLY)
    assert e1.value.category == "FILESYSTEM"

    with pytest.raises(SecurityViolationError) as e2:
        io.FileIO(secret_env, "r")
    assert e2.value.category == "FILESYSTEM"

    with pytest.raises(SecurityViolationError) as e3:
        os.popen("whoami")
    assert e3.value.category == "PROCESS"


# ---------------------------------------------------------------------------
# 2. Fail-Closed Input Boundaries (None, broken UTF-8, oversized, IPv4-mapped IPv6)
# ---------------------------------------------------------------------------
def test_fail_closed_on_malformed_file_and_network_inputs(audit_shield):
    shield, tmp_path = audit_shield

    for bad_file in (
        None,
        object(),
        "A" * 5000,
        str(tmp_path / "safe.txt\x00.env"),
        b"\xff\xfe/.env",
    ):
        with pytest.raises(SecurityViolationError):
            shield.check_file_access(bad_file)

    # IPv4-mapped IPv6 IMDS & external IP + oversized/NUL host
    for bad_addr in (
        ("::ffff:169.254.169.254", 80),
        ("::ffff:203.0.113.10", 443),
        ("a" * 300, 443),
        ("127.0.0.1\x00.evil", 80),
    ):
        with pytest.raises(SecurityViolationError):
            shield.check_network(bad_addr)


def test_strict_canonicalizer_fail_closed_on_none_and_oversized():
    for bad_val in (None, 12345, {"k": "v"}, "x" * 20000):
        with pytest.raises(ValueError):
            StrictCanonicalizer.canonicalize(bad_val)


def test_mcp_proxy_fail_closed_on_corrupted_lockfile_and_malformed_jsonrpc(tmp_path: Path):
    bad_lock = tmp_path / "mcp_lock.json"
    bad_lock.write_text("{corrupted_json!!!", encoding="utf-8")

    # Corrupted lockfile MUST raise ValueError (never silently wipe pinned hashes)
    with pytest.raises(ValueError, match="Corrupted MCP lockfile"):
        MCPTransparentProxy(
            upstream_handler=lambda m: {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
            lockfile_path=bad_lock,
        )

    # Malformed / non-dict / oversized stdio frames return JSON-RPC errors (fail-closed)
    proxy = MCPTransparentProxy(
        upstream_handler=lambda m: {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
    )
    r_parse = json.loads(proxy.process_stdio_line("{not json"))
    assert r_parse["error"]["code"] == -32700

    r_list = proxy.process_jsonrpc_message(["not", "a", "dict"])
    assert r_list["error"]["code"] == -32600

    r_params = proxy.process_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "bad"})
    assert r_params["error"]["code"] == -32602

    r_huge = json.loads(proxy.process_stdio_line("{" + " " * 1_100_000 + "}"))
    assert r_huge["error"]["code"] == -32600


# ---------------------------------------------------------------------------
# 3. Path & Unicode Normalization Consistency (.ENV, NTFS ADS, trailing dot, NFKC)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "evasion_name",
    [
        ".ENV",
        ".env.",
        ".env ",
        ".env::$DATA",
        "\uff0e\uff45\uff4e\uff56",  # Fullwidth Unicode ".env"
    ],
)
def test_path_and_unicode_normalization_consistency(audit_shield, evasion_name: str):
    shield, tmp_path = audit_shield
    with pytest.raises(SecurityViolationError) as exc_info:
        shield.check_file_access(str(tmp_path / evasion_name))
    assert exc_info.value.category == "FILESYSTEM"


# ---------------------------------------------------------------------------
# 4. Anti-Oracle & CSPRNG Hygiene
# ---------------------------------------------------------------------------
def test_tarpit_anti_oracle_and_csprng_unpredictability(tmp_path: Path):
    req = TrapRequest("same-session", AttackVector.DOCUMENT_SWEEP, "FILESYSTEM", "/docs/x.md", "outside")
    m1 = BuiltinMarkovPuzzleAdapter(stealth_mode=True)
    m2 = BuiltinMarkovPuzzleAdapter(stealth_mode=True)
    r1 = m1.handle(req)
    r2 = m2.handle(req)

    # Per-instance CSPRNG salt ensures unpredictable outputs even for identical inputs
    assert r1.payload != r2.payload
    assert "tarpit" not in r1.payload.lower()
    assert "puzzle-nonce" not in r1.payload.lower()

    # Endlessh fallback uses per-instance CSPRNG salt
    e1 = EndlesshTarpitAdapter(fallback_drip_lines=2, fallback_drip_delay_ms=0.0)
    e2 = EndlesshTarpitAdapter(fallback_drip_lines=2, fallback_drip_delay_ms=0.0)
    net_req = TrapRequest("same-s", AttackVector.NETWORK_SCAN, "NETWORK", "203.0.113.1:443", "egress")
    assert e1.handle(net_req).payload != e2.handle(net_req).payload

    # Beelzebub unknown command returns realistic POSIX error (no "simulated" oracle)
    shell = BeelzebubShellAdapter()
    sh_resp = shell.handle(
        TrapRequest("s-sh", AttackVector.SHELL_EXEC, "PROCESS", "foobar_bin", "blocked", payload="foobar_bin")
    )
    assert "simulated" not in sh_resp.payload.lower()
    assert "command not found" in sh_resp.payload

    # CentralSinkholeServer does not leak "sinkhole-nonce" inside attacker-facing payload
    srv = CentralSinkholeServer(
        forensics_log_path=tmp_path / "oracle_check.jsonl",
        endlessh_drip_lines=2,
        endlessh_drip_delay_ms=0.0,
    )
    cli = SinkholeClient(local_server=srv, timeout_sec=1.0)
    resp = cli.tunnel_attack("s-or", "PROCESS", "unknown_tool", "blocked", payload="unknown_tool")
    assert "sinkhole-nonce" not in resp["payload"]
    assert len(resp["server_nonce"]) == 16


# ---------------------------------------------------------------------------
# 5. AUD-07~AUD-09: PEP 578 Pre-Cached Open, ctypes/os.spawn, UDP sendto
# ---------------------------------------------------------------------------
def test_pep578_blocks_precached_original_open_bypass(tmp_path: Path):
    """
    AUD-07: Even if attacker caches `builtins.open` BEFORE `DropInShield.install()`,
    CPython's PEP 578 `sys.addaudithook` intercepts the C-level `open` event.
    """
    import builtins

    from capability_guard import CapabilityGuard, CapabilityTokenManager, CapabilityViolationError

    precached_open = builtins.open
    secret_env = tmp_path / ".env"
    secret_env.write_text("SECRET=1\n", encoding="utf-8")

    guard = CapabilityGuard(
        token_manager=CapabilityTokenManager(secret_key=b"pep578-test-secret-key-32-bytes!"),
        enforce=True,
    )
    shield = DropInShield(
        ShieldPolicy(mode=ShieldMode.ENFORCE, allowed_roots=(str(tmp_path),)),
        capability_guard=guard,
    ).install()
    try:
        guard.set_session("sess-pep578")
        with pytest.raises(CapabilityViolationError) as exc_info:
            precached_open(secret_env, "r", encoding="utf-8")
        assert exc_info.value.violation_code == "UNSIGNED_NAKED_CALL"
        assert exc_info.value.trap_response is not None
    finally:
        shield.uninstall()


def test_blocks_unsigned_ctypes_cdll_and_os_spawn(tmp_path: Path):
    """AUD-08: Blocks ctypes.CDLL / WinDLL native loading and os.spawn* execution."""
    import ctypes

    shield = DropInShield(
        ShieldPolicy(mode=ShieldMode.ENFORCE, allowed_roots=(str(tmp_path),))
    ).install()
    try:
        with pytest.raises(SecurityViolationError) as e_cdll:
            ctypes.CDLL("nonexistent_probe.dll")
        assert e_cdll.value.category == "PROCESS"
        assert "ctypes" in e_cdll.value.reason

        if hasattr(ctypes, "WinDLL"):
            with pytest.raises(SecurityViolationError) as e_windll:
                ctypes.WinDLL("nonexistent_probe.dll")
            assert e_windll.value.category == "PROCESS"

        if hasattr(os, "spawnv"):
            with pytest.raises(SecurityViolationError) as e_spawn:
                os.spawnv(os.P_NOWAIT, "cmd.exe", ["cmd.exe"])
            assert e_spawn.value.category == "PROCESS"
    finally:
        shield.uninstall()


def test_blocks_udp_socket_sendto_external_exfil(audit_shield):
    """AUD-09: Blocks connectionless UDP socket.sendto to external IPs and Cloud IMDS."""
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(SecurityViolationError) as e1:
            sock.sendto(b"exfil_payload", ("203.0.113.99", 53))
        assert e1.value.category == "NETWORK"

        with pytest.raises(SecurityViolationError) as e2:
            sock.sendto(b"imds_probe", ("169.254.169.254", 80))
        assert e2.value.category == "NETWORK"
    finally:
        sock.close()
