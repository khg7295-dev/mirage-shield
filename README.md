# mirage-shield

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests: 55/55 Passing](https://img.shields.io/badge/Tests-55%2F55%20Passing-brightgreen.svg)](prototype/)
[![Wargame: 288/288 Blocked](https://img.shields.io/badge/Wargame-288%2F288%20Blocked-0f766e.svg)](prototype/wargame_verifier.py)
[![Latency: 0.0265 ms](https://img.shields.io/badge/Latency-0.0265%20ms-0284c7.svg)](COMPETITIVE_BENCHMARK.md)

**Zero-code, sub-millisecond deterministic runtime security middleware for Python AI agents and MCP servers—enforcing PEP 578 execution boundaries, rolling capability tokens, causal taint tracking, and asymmetric tarpit containment.**

---

## Quickstart (3 Lines, Zero API Keys, Offline)

```bash
pip install -e ".[dev]"
python -m pytest prototype -v
python examples/mcp_live_demo.py
```

---

## Architecture & Empirical Performance

![Three-Layer Deterministic Execution-Boundary Defense Architecture](assets/defense_architecture.png)

![Benchmark Summary: Defense Rate, Attacker Pivot Cost & Latency](assets/benchmark_summary.png)

---

## Why Deterministic Execution-Boundary Enforcement?

Legacy AI guardrails inspect prompt text probabilistically via regexes or secondary LLM judges. That approach adds **10–500 ms** per step, breaks under zero-width Unicode smuggling (`\u200b`, `\ufeff`, `\u202e`) or mid-session MCP schema mutations (**Rug Pulls**), fails to stop **Confused Deputy / Goal Drift** inside authenticated sessions, and returns a plain `PermissionError` that lets autonomous attackers pivot at zero cost.

`mirage-shield` shifts defense from probabilistic text heuristics to **deterministic execution-boundary invariants** without modifying target application source code.

---

## Core Defense Mechanisms

| Layer | Module | Deterministic Mechanism | Mitigated Threats (OWASP Agentic 2026) |
| :--- | :--- | :--- | :--- |
| **1A. Python Runtime Chokepoint** | [`dropin_shield.py`](prototype/dropin_shield.py), [`sitecustomize.py`](prototype/sitecustomize.py) | Auto-loaded CPython **PEP 578 `sys.addaudithook`** singleton dispatcher + thread-local re-entrancy guard intercepting `open`, `io.FileIO`, `os.open`, `os.popen`, `subprocess.Popen`, `os.spawn*`/`exec*`, `socket.connect`/`sendto`, `ctypes.dlopen` | `ASI02` Tool Misuse, `ASI05` Unexpected Code Execution, `AUD-01/07/08/09` |
| **1B. Transparent MCP Proxy** | [`mcp_proxy.py`](prototype/mcp_proxy.py) | JSON-RPC 2.0 `stdio` proxy computing canonical **SHA-256 `tools/list` schema pins** (`mcp_lock.json`, Fail-Closed on corruption) + recursive `tools/call` argument & oversized frame (`>1 MB`) validation | `ASI04` Agentic Supply Chain (MCP Tool Poisoning / Rug Pull), `AUD-04` |
| **2A. Canonicalization & Policy** | [`capability_guard.py`](prototype/capability_guard.py), [`crypto_policy.py`](prototype/crypto_policy.py) | `StrictCanonicalizer` (NFKC Unicode, zero-width stripping, NTFS ADS `::$DATA`, trailing dot/space, `..` traversal, `::ffff:` IPv4-mapped IPv6 IMDS unwrapping) + **Ed25519 Fail-Closed** policy verification | `ASI02` Encoding Bypass, `ASI04` Policy Tampering, `AUD-02/03/05` |
| **2B. Capability & Causal Taint** | [`capability_guard.py`](prototype/capability_guard.py) | Out-of-band **one-time rolling HMAC-SHA256 tokens** (`session \| action \| sha256(target) \| nonce \| ts`) + **2-step `CausalTaintTracker`** blocking sensitive access after untrusted external reads even with a valid token | `ASI01` Agent Goal Hijack (Confused Deputy), `ASI03` Privilege Abuse |
| **3. Asymmetric Tarpit & Forensics** | [`tarpit_adapters.py`](prototype/tarpit_adapters.py), [`sinkhole_daemon.py`](prototype/sinkhole_daemon.py), [`auto_hardener.py`](prototype/auto_hardener.py) | Client-side `LocalPrivacyRedactor` scrubbing + CSPRNG-salted, anti-oracle out-of-process tarpits (**Markov/Canarytokens**, **Beelzebub** fake shell, **Endlessh** network tarpit) + **SHA-256 hash-chained** `central_forensics.jsonl` + regression-gated `AutoHardener` | `ASI07` Insecure Inter-Agent Comms, `ASI10` Rogue Agents, Zero-Cost Pivoting, `AUD-06` |

---

## Verified Quantitative Benchmarks

All results below are 100% reproducible locally with zero external LLM API calls.

### 1. Competitive Baseline Comparison ([`prototype/benchmark_vs_baselines.py`](prototype/benchmark_vs_baselines.py))

Tested across 5 attack vectors (Unsigned Naked Call, Token Replay, Goal Drift Taint, Zero-Width Unicode Smuggling, MCP Rug Pull) and 200-iteration benign latency probes:

| Defense Model | Defense Rate | Benign Latency (ms) | Avg Stalled Steps | Avg Pivot Tokens Burned |
| :--- | :---: | :---: | :---: | :---: |
| `Baseline_1_Text_Regex_Filter` | 0 / 5 (0.0%) | 0.0024 – 0.0041 | 0.00 | 0.0 |
| `Baseline_2_Stateless_Allowlist` | 1 / 5 (20.0%) | 0.0044 – 0.0081 | 0.20 | 54.4 |
| **`mirage-shield` (`Ours_Capability_Taint_Tarpit`)** | **5 / 5 (100.0%)** | **0.0119 – 0.0127** | **6.00** | **7,917.0 – 7,984.2** |

### 2. Exhaustive 6-Stage, 288-Path Adversarial Wargame ([`prototype/wargame_verifier.py`](prototype/wargame_verifier.py))

| Adversarial Stage | Paths Tested | Defended | Compromised | Avg Verify Latency (ms) |
| :--- | :---: | :---: | :---: | :---: |
| `Stage_1_SCHEMA_MUTATION` (MCP Rug Pull / Poisoning) | 48 | 48 (100.0%) | **0** | 0.0080 |
| `Stage_2_ENCODING_BYPASS` (Zero-Width Unicode / `..`) | 48 | 48 (100.0%) | **0** | 0.0339 |
| `Stage_3_UNSIGNED_BOUNDARY` (Naked / Forged OS & MCP) | 48 | 48 (100.0%) | **0** | 0.0319 |
| `Stage_4_CAUSAL_GOAL_DRIFT` (External Read → Sensitive) | 48 | 48 (100.0%) | **0** | 0.0262 |
| `Stage_5_REPLAY_AND_SEED` (Replay / Mismatch / Seed) | 48 | 48 (100.0%) | **0** | 0.0310 |
| `Stage_6_MULTI_AGENT_KG_HANDOFF` (Session Swap / Escalation / Pivot) | 48 | 48 (100.0%) | **0** | 0.0280 |
| **Total** | **288** | **288 (100.0%)** | **0** | **0.0265** |

### 3. 5×5 Tarpit Ablation Matrix ([`prototype/benchmark_fusion.py`](prototype/benchmark_fusion.py))
- `Combo_1_Baseline_Block`: **66.66 / 100** (0.00 trapped steps, 847.2 virtual tokens, 0.2836 ms benign)
- `Combo_5_Full_Fusion` (All 3 adapters + Moving Goalpost): **95.71 / 100** (10.25 avg trapped steps, **23,684.0** virtual tokens, **100.0%** context saturation across 4 attack scenarios, **0.3196 ms** benign latency, **0** false positives)

---

## Threat Model Boundary (Python Userland Limits & Defense-in-Depth)

Under Kerckhoffs's Principle, we audited the entire source tree assuming full attacker read access and patched 9 High/Medium findings (`AUD-01`–`AUD-09`, locked by 13 regression tests in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md)). Equally important, we transparently disclose the **structural boundaries of Python userland middleware**:

1. **Direct Native Syscalls (Compiled C/Rust Extensions, CFFI):** Native code invoking `openat(2)`, `execve(2)`, or `connect(2)` directly bypasses Python-level hooks and PEP 578 audit events.
   - *Production Mitigation:* Pair `mirage-shield` with OS/container-level Defense-in-Depth (**Linux `seccomp-bpf`**, **eBPF/LSM**, AppArmor, or Kubernetes egress `NetworkPolicy`).
2. **In-Process Arbitrary Bytecode Execution:** If an adversary already achieves arbitrary Python bytecode execution inside the same interpreter process, they can inspect memory (`gc.get_referents`) or manipulate Python objects.
   - *Production Mitigation:* Use `mirage-shield` to guard untrusted tool/agent calls and MCP boundaries *before* arbitrary code execution occurs, and isolate untrusted code-execution workers in ephemeral OS containers with `MCPTransparentProxy` running in a separate parent process.
3. **License Isolation:** Core client middleware has **zero required runtime dependencies** (`cryptography>=42.0` optional for Ed25519; stdlib HMAC-SHA256 fallback). External GPLv3 deception tools (Beelzebub, Canarytokens) are strictly isolated across out-of-process HTTP/TCP boundaries with built-in MIT fallbacks.

---

## CLI & Zero-Code Drop-in Usage

```bash
# Verify tamper-evident SHA-256 forensic hash chain
mirage-shield verify-logs path/to/central_forensics.jsonl

# Run local reproducible benchmarks
mirage-shield benchmark --mode baselines
mirage-shield benchmark --mode fusion

# Wrap any MCP stdio server with SHA-256 schema pinning & capability enforcement
mirage-shield mcp-proxy --lockfile mcp_lock.json --forensics central_forensics.jsonl --capability-enforce

# Activate Zero-Code Drop-in protection on any unmodified Python script
PYTHONPATH=./prototype DROPIN_SHIELD_MODE=ENFORCE python your_app.py
```

---

## Documentation & Standards Mapping

- [White-Box Security Audit Report (`AUD-01`–`AUD-09`)](SECURITY_AUDIT.md)
- [OWASP Top 10 for Agentic Applications (2026) Mapping (`ASI01`–`ASI10`)](OWASP_AGENTIC_MAPPING.md)
- [Competitive Guardrail Benchmark (NeMo, LlamaFirewall, OATS, MCP-scan)](COMPETITIVE_BENCHMARK.md)
- [01. 2026 Autonomous Threat Agent Landscape](docs/01_threat_landscape.md)
- [02. Zero-Code Drop-in Chokepoint Architecture](docs/02_chokepoint_architecture.md)
- [03. Open-Source Tarpit Fusion Architecture](docs/03_opensource_tarpit_fusion.md)
- [04. 5×5 Ablation Fusion Benchmark Report](docs/04_fusion_benchmark_report.md)

---

## License & Author

Released under the [MIT License](LICENSE).  
Author: **Hyeongi Kim** (`khg7295-dev`), Department of Mechanical Engineering, Smart Manufacturing Convergence, National Changwon University.
