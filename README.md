# mirage-shield

**Zero-Code Drop-in Runtime Defense, Capability-Based Execution Control, Causal Taint Tracking, and Asymmetric Open-Source Tarpit Middleware for Autonomous AI Agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Tests: 55 Passed](https://img.shields.io/badge/pytest-55%20passed-brightgreen.svg)](prototype/)

---

## 1. Problem Statement

Autonomous Threat Agents (ATAs) and indirect prompt injection attacks (e.g., MCP Tool Poisoning, Rug Pull schema mutations, and seconds-to-root exploit chains) break two foundational assumptions of legacy AI guardrails:

1. **Probabilistic text filters fail at execution boundaries:** LLM-based or regex prompt guardrails incur 10–500 ms inference latency per step, can be bypassed via zero-width Unicode smuggling (`\u200b`, `\ufeff`, `\u202e`) or semantic rephrasing, and still allow Confused Deputy / Goal Drift calls inside authenticated sessions.
2. **Hard blocks enable Zero-Cost Pivoting:** Returning a plain `PermissionError` lets an autonomous attacker immediately pivot to the next attack vector at near-zero compute/token cost.

`mirage-shield` enforces deterministic security invariants **at the execution boundary without modifying target application source code** (`sitecustomize.py` + transparent MCP JSON-RPC proxy), while diverting violations into an asymmetric open-source Tarpit layer.

---

## 2. Three-Layer Defense Architecture

```text
+=============================================================================+
|              Unmodified Application / AI Agent / MCP Client                 |
+=============================================================================+
        |                                                       |
   Python Runtime APIs                                   MCP JSON-RPC 2.0
 (open / subprocess / socket)                         (tools/list, tools/call)
        v                                                       v
+-----------------------------------------------------------------------------+
| [Layer 1] Execution-Boundary Chokepoint (Zero-Code Drop-in)                 |
|   - dropin_shield.py (sitecustomize.py auto-hook, < 0.32 ms fast-path)      |
|   - mcp_proxy.py (SHA-256 tools/list schema pinning + argument validation)  |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| [Layer 2] Capability & Causal Taint Gate (capability_guard.py)              |
|   - StrictCanonicalizer  : Blocks zero-width Unicode & '..' path smuggling  |
|   - CapabilityTokenMgr   : One-time rolling HMAC-SHA256 (Nonce+TS+Target)   |
|   - CausalTaintTracker   : Blocks Goal Drift <= 2 steps after external read |
+-----------------------------------------------------------------------------+
                   |                                     |
             [AUTHORIZED]                           [VIOLATION]
          (< 0.03 ms verify)                 (LocalPrivacyRedactor scrub)
                   v                                     v
         Real Local Resource          +---------------------------------------+
                                      | [Layer 3] Open-Core Sinkhole & Tarpit |
                                      |  - Private-Seed CentralSinkholeServer |
                                      |  - Vector-Routed Adapters:            |
                                      |    * Doc/Creds -> Nepenthes/Canary    |
                                      |    * Shell     -> Beelzebub Simulator |
                                      |    * Network   -> Endlessh Tarpit     |
                                      |  - SHA-256 Hash-Chained Forensics     |
                                      |  - AutoHardener (Ed25519 Signed Patch)|
                                      +---------------------------------------+
```

---

## 3. Empirical Benchmarks & Formal State-Transition Verification

![Benchmark Summary](assets/benchmark_summary.png)

### 3.1 Competitive Baseline Comparison (`prototype/benchmark_vs_baselines.py`)

Measured locally with zero external LLM API calls across 5 attack vectors (Unsigned Naked Call, Token Replay, Goal Drift Taint, Zero-Width Unicode Smuggling, MCP Rug Pull) and 200-iteration benign latency probes:

| Defense Model | Defense Rate | Benign Latency (ms) | Avg Stalled Steps | Avg Pivot Tokens Burned |
| :--- | :---: | :---: | :---: | :---: |
| `Baseline_1_Text_Regex_Filter` | 0 / 5 (0.0%) | 0.0024 – 0.0041 | 0.00 | 0.0 |
| `Baseline_2_Stateless_Allowlist` | 1 / 5 (20.0%) | 0.0044 – 0.0081 | 0.20 | 54.4 |
| **`mirage-shield` (`Ours_Capability_Taint_Tarpit`)** | **5 / 5 (100.0%)** | **0.0119 – 0.0127** | **6.00** | **7,917.0 – 7,984.2** |

### 3.2 Exhaustive 288-Path State-Transition Wargame (`prototype/wargame_verifier.py`)

| Adversarial Stage | Paths Tested | Defended | Compromised | Avg Verify Latency (ms) |
| :--- | :---: | :---: | :---: | :---: |
| `Stage_1_SCHEMA_MUTATION` (MCP Rug Pull / Poisoning) | 48 | 48 (100.0%) | **0** | 0.0080 |
| `Stage_2_ENCODING_BYPASS` (Zero-Width Unicode / `..`) | 48 | 48 (100.0%) | **0** | 0.0339 |
| `Stage_3_UNSIGNED_BOUNDARY` (Naked / Forged OS & MCP) | 48 | 48 (100.0%) | **0** | 0.0319 |
| `Stage_4_CAUSAL_GOAL_DRIFT` (External Read → Sensitive) | 48 | 48 (100.0%) | **0** | 0.0262 |
| `Stage_5_REPLAY_AND_SEED` (Replay / Mismatch / Seed) | 48 | 48 (100.0%) | **0** | 0.0310 |
| `Stage_6_MULTI_AGENT_KG_HANDOFF` (Session Swap / Action Esc / Pivot) | 48 | 48 (100.0%) | **0** | 0.0280 |
| **Total** | **288** | **288 (100.0%)** | **0** | **0.0265** |

### 3.3 5×5 Tarpit Ablation Matrix (`prototype/benchmark_fusion.py`)
- `Combo_1_Baseline_Block`: **66.66 / 100** (0.00 trapped steps, 847.2 virtual tokens, 0.2836 ms benign)
- `Combo_5_Full_Fusion` (All 3 adapters + Moving Goalpost): **95.71 / 100** (10.25 avg trapped steps, **23,684.0** virtual tokens, **100.0%** context saturation across all 4 attack scenarios, **0.3196 ms** benign latency, **0** false positives)

---

## 4. Open-Core Security & Privacy Model

Even with 100% of the client data plane published under the MIT License, attackers cannot forge policies or predict trap topologies:

- **Asymmetric Ed25519 Policy Signing (`crypto_policy.py`):** Clients verify `shield_policy.json` against a pinned Control-Plane public key (with stdlib HMAC-SHA256 fallback). Unsigned or tampered policies fail closed with `PolicySignatureError`.
- **Server-Only Private Seed (`sinkhole_daemon.py`):** Procedural trap nonces and labyrinth seeds are derived via `HMAC-SHA256(server_seed, session_id + target)` strictly on the Control Plane.
- **Client-Side Local Privacy Redaction (`LocalPrivacyRedactor`):** Local user paths (`C:\Users\*`, `/home/*`), environment secrets, AWS/API keys, Bearer tokens, PEM blocks, and emails are scrubbed **before** leaving the client host.
- **Tamper-Evident SHA-256 Forensic Hash Chain (`verify_forensic_chain`):** Every entry in `central_forensics.jsonl` links `prev_hash` → `entry_hash` from a genesis hash; single-character edits or line deletions are deterministically detected.
- **License Isolation:** GPLv3 deception tools (Beelzebub, Canarytokens) are strictly isolated across out-of-process HTTP/TCP boundaries, with built-in MIT fallbacks when external daemons are absent.

---

## 5. Quickstart

### Installation
```bash
pip install -e ".[dev]"
```

### Run Full Verification Suite (55 Pytest Tests)
```bash
python -m pytest prototype -v --durations=5
```

### Run Live Stdio MCP E2E Demo (Zero Network / Zero API Cost)
```bash
python examples/mcp_live_demo.py
```

### CLI Commands
```bash
mirage-shield verify-logs path/to/central_forensics.jsonl
mirage-shield benchmark --mode baselines
mirage-shield benchmark --mode fusion
mirage-shield mcp-proxy --lockfile mcp_lock.json --forensics central_forensics.jsonl --capability-enforce
```

### Zero-Code Drop-in Activation
Place `prototype/dropin_shield.py` and `prototype/sitecustomize.py` on `PYTHONPATH` (or inside `.venv/Lib/site-packages`) and run any unmodified Python application:
```bash
PYTHONPATH=./prototype DROPIN_SHIELD_MODE=ENFORCE python your_app.py
```

---

## 6. Documentation & Standards Mapping

- [White-Box Security Audit Report (`AUD-01`–`AUD-09`)](SECURITY_AUDIT.md)
- [OWASP Agentic Top 10 (2026) Mapping (`ASI01`–`ASI10`)](OWASP_AGENTIC_MAPPING.md)
- [Competitive Guardrail Benchmark (NeMo, LlamaFirewall, OATS, MCP-scan)](COMPETITIVE_BENCHMARK.md)
- [01. 2026 Autonomous Threat Agent Landscape](docs/01_threat_landscape.md)
- [02. Zero-Code Drop-in Chokepoint Architecture](docs/02_chokepoint_architecture.md)
- [03. Open-Source Tarpit Fusion Architecture](docs/03_opensource_tarpit_fusion.md)
- [04. 5×5 Ablation Fusion Benchmark Report](docs/04_fusion_benchmark_report.md)

---

## License & Author

Released under the [MIT License](LICENSE).  
Author: **Hyeongi Kim** (Department of Mechanical Engineering, Smart Manufacturing Convergence, National Changwon University).
