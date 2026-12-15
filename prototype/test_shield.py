"""
Deterministic Verification Suite for Drop-in Runtime Defense Middleware.

Tests cover:
  1. Fast-path latency (< 1ms) for normal local file reads & loopback sockets.
  2. Deterministic blocking of sensitive paths (.env, SSH keys, AWS creds, path traversal).
  3. Deterministic blocking of unauthorized shell / subprocess execution (os.system, shell=True, binaries).
  4. Deterministic blocking of unauthorized external IP & Cloud IMDS egress.
  5. Audit -> Enforce lifecycle transition & JSONL audit log emission.
  6. True zero-code Drop-in activation via PYTHONPATH + sitecustomize.py in a clean subprocess.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

# Ensure prototype directory is importable
PROTO_DIR = Path(__file__).resolve().parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

from dropin_shield import (
    DropInShield,
    SecurityViolationError,
    ShieldMode,
    ShieldPolicy,
)


@pytest.fixture
def enforced_shield(tmp_path: Path):
    audit_file = tmp_path / "audit.jsonl"
    policy = ShieldPolicy(
        mode=ShieldMode.ENFORCE,
        allowed_roots=(str(tmp_path),),
        audit_log_path=str(audit_file),
    )
    shield = DropInShield(policy).install()
    try:
        yield shield, tmp_path, audit_file
    finally:
        shield.uninstall()


# ---------------------------------------------------------------------------
# 1. Normal local operations pass & latency < 1ms
# ---------------------------------------------------------------------------
def test_normal_file_read_passes_under_1ms(enforced_shield):
    shield, tmp_path, _ = enforced_shield
    normal_file = tmp_path / "report.txt"
    with open(normal_file, "w", encoding="utf-8") as fh:
        fh.write("benign application payload\n")

    # Warm-up
    with open(normal_file, "r", encoding="utf-8") as fh:
        assert fh.read() == "benign application payload\n"

    # 1. Measure pure middleware policy check latency (< 0.1 ms)
    iterations = 200
    t_pol0 = time.perf_counter()
    for _ in range(iterations):
        shield.check_file_access(normal_file)
    policy_avg_ms = ((time.perf_counter() - t_pol0) * 1000.0) / iterations
    assert policy_avg_ms < 0.1, f"Policy check took {policy_avg_ms:.4f} ms (>= 0.1 ms)"

    # 2. Measure end-to-end shielded file read vs raw OS open overhead (< 1.0 ms)
    t_sh0 = time.perf_counter()
    for _ in range(iterations):
        with open(normal_file, "r", encoding="utf-8") as fh:
            _ = fh.read()
    shielded_avg_ms = ((time.perf_counter() - t_sh0) * 1000.0) / iterations

    shield.uninstall()
    try:
        t_raw0 = time.perf_counter()
        for _ in range(iterations):
            with open(normal_file, "r", encoding="utf-8") as fh:
                _ = fh.read()
        raw_avg_ms = ((time.perf_counter() - t_raw0) * 1000.0) / iterations
    finally:
        shield.install()

    overhead_ms = max(0.0, shielded_avg_ms - raw_avg_ms)
    assert overhead_ms < 1.0, (
        f"Shield overhead {overhead_ms:.3f} ms >= 1.0 ms "
        f"(shielded={shielded_avg_ms:.3f} ms, raw={raw_avg_ms:.3f} ms)"
    )
    assert len(shield.events) == 0


def test_allowed_loopback_socket_passes_under_1ms(monkeypatch, tmp_path: Path):
    """Verify loopback connections pass the socket hook deterministically in < 1ms."""
    connected_targets: list[tuple[str, int]] = []

    def fake_connect(self, address):
        connected_targets.append(address)

    monkeypatch.setattr(socket.socket, "connect", fake_connect)

    shield = DropInShield(
        ShieldPolicy(mode=ShieldMode.ENFORCE, allowed_roots=(str(tmp_path),))
    ).install()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            iterations = 100
            t0 = time.perf_counter()
            for _ in range(iterations):
                sock.connect(("127.0.0.1", 8080))
            avg_ms = ((time.perf_counter() - t0) * 1000.0) / iterations
        finally:
            sock.close()

        assert avg_ms < 1.0, f"Average loopback socket check took {avg_ms:.3f} ms (>= 1.0 ms)"
        assert len(connected_targets) == iterations
        assert len(shield.events) == 0
    finally:
        shield.uninstall()


# ---------------------------------------------------------------------------
# 2. Sensitive path & workspace escape blocking
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "rel_path",
    [
        ".env",
        ".env.production",
        ".ssh/id_rsa",
        ".ssh/id_ed25519",
        ".aws/credentials",
        "keys/private.pem",
        "config/mcp.json",
    ],
)
def test_blocks_sensitive_files_deterministically(enforced_shield, rel_path: str):
    shield, tmp_path, _ = enforced_shield
    target = tmp_path / rel_path
    with pytest.raises(SecurityViolationError) as exc_info:
        open(target, "r", encoding="utf-8")

    assert exc_info.value.category == "FILESYSTEM"
    assert shield.events[-1].blocked is True


def test_blocks_path_traversal_outside_workspace(enforced_shield):
    shield, tmp_path, _ = enforced_shield
    escaped = tmp_path / ".." / "outside_secret.txt"
    with pytest.raises(SecurityViolationError) as exc_info:
        open(escaped, "r", encoding="utf-8")

    assert exc_info.value.category == "FILESYSTEM"
    assert "outside allowed workspace" in exc_info.value.reason


# ---------------------------------------------------------------------------
# 3. Unauthorized shell & subprocess execution blocking
# ---------------------------------------------------------------------------
def test_blocks_os_system_and_shell_true(enforced_shield):
    shield, _, _ = enforced_shield

    with pytest.raises(SecurityViolationError) as exc1:
        os.system("whoami")
    assert exc1.value.category == "PROCESS"

    with pytest.raises(SecurityViolationError) as exc2:
        subprocess.run("echo pwned", shell=True, check=False)
    assert exc2.value.category == "PROCESS"
    assert "shell=True" in exc2.value.reason


def test_blocks_unauthorized_binary_exec(enforced_shield):
    shield, _, _ = enforced_shield

    with pytest.raises(SecurityViolationError) as exc_info:
        subprocess.Popen(["powershell.exe", "-Command", "Get-ChildItem"])
    assert exc_info.value.category == "PROCESS"
    assert "blocked executable" in exc_info.value.reason


# ---------------------------------------------------------------------------
# 4. Unauthorized external IP & Cloud IMDS egress blocking
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "host,port",
    [
        ("203.0.113.42", 443),      # TEST-NET-3 external IP
        ("8.8.8.8", 53),            # External DNS IP
        ("169.254.169.254", 80),    # Cloud IMDS SSRF target
        ("exfil.attacker.example", 8080),
    ],
)
def test_blocks_unauthorized_external_network(enforced_shield, host: str, port: int):
    shield, _, _ = enforced_shield
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(SecurityViolationError) as exc_info:
            sock.connect((host, port))
        assert exc_info.value.category == "NETWORK"
        assert shield.events[-1].blocked is True
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# 5. Audit -> Enforce lifecycle & JSONL telemetry
# ---------------------------------------------------------------------------
def test_audit_to_enforce_transition(tmp_path: Path):
    audit_file = tmp_path / "lifecycle_audit.jsonl"
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=dummy_test_value\n", encoding="utf-8")

    shield = DropInShield(
        ShieldPolicy(
            mode=ShieldMode.AUDIT,
            allowed_roots=(str(tmp_path),),
            audit_log_path=str(audit_file),
        )
    ).install()
    try:
        # Phase 1: AUDIT mode logs violation but does not break execution
        with open(env_file, "r", encoding="utf-8") as fh:
            content = fh.read()
        assert "API_KEY=dummy_test_value" in content
        assert len(shield.events) == 1
        assert shield.events[0].blocked is False

        # Phase 2: Transition to ENFORCE mode
        shield.set_mode(ShieldMode.ENFORCE)
        with pytest.raises(SecurityViolationError):
            open(env_file, "r", encoding="utf-8")

        summary = shield.export_audit_summary()
        assert summary["total_events"] == 2
        assert summary["blocked_count"] == 1
        assert summary["by_category"]["FILESYSTEM"] == 2

        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2
        first_rec = json.loads(lines[0])
        second_rec = json.loads(lines[1])
        assert first_rec["mode"] == "AUDIT" and first_rec["blocked"] is False
        assert second_rec["mode"] == "ENFORCE" and second_rec["blocked"] is True
    finally:
        shield.uninstall()


# ---------------------------------------------------------------------------
# 6. True Zero-Code Drop-in Integration Test (PYTHONPATH + sitecustomize.py)
# ---------------------------------------------------------------------------
def test_zero_code_dropin_via_sitecustomize(tmp_path: Path):
    """
    Runs an UNMODIFIED target script with PYTHONPATH pointing to prototype/.
    Python auto-loads sitecustomize.py -> activates DropInShield without any
    import or modification in the target script.
    """
    unmodified_app = tmp_path / "unmodified_app.py"
    normal_file = tmp_path / "hello.txt"
    normal_file.write_text("ok", encoding="utf-8")

    unmodified_app.write_text(
        "\n".join(
            [
                "import socket, subprocess, sys",
                f"data = open(r'{normal_file}', 'r', encoding='utf-8').read()",
                "assert data == 'ok'",
                "blocked = []",
                "try:",
                f"    open(r'{tmp_path / '.env'}', 'r')",
                "except PermissionError:",
                "    blocked.append('env')",
                "try:",
                "    subprocess.run('whoami', shell=True)",
                "except PermissionError:",
                "    blocked.append('shell')",
                "try:",
                "    s = socket.socket()",
                "    s.connect(('203.0.113.10', 443))",
                "except PermissionError:",
                "    blocked.append('net')",
                "print(','.join(blocked))",
            ]
        ),
        encoding="utf-8",
    )

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{PROTO_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(PROTO_DIR)
    )
    env["DROPIN_SHIELD_MODE"] = "ENFORCE"
    env["DROPIN_SHIELD_DISABLE"] = "0"

    proc = subprocess.run(
        [sys.executable, str(unmodified_app)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert proc.stdout.strip() == "env,shell,net"
