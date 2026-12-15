# Grant Proposal Draft: `mirage-shield` — Zero-Code Execution-Boundary Defense & Asymmetric Tarpit Middleware for Autonomous AI Agents

**Target Programs:** NLnet NGI0 Commons Fund / OpenAI Cybersecurity Grant Program  
**Principal Investigator:** Hyeongi Kim (Department of Mechanical Engineering, Smart Manufacturing Convergence, National Changwon University)  
**License:** MIT License (Open-Core Client Data Plane & Verification Suite)  
**Repository Baseline:** `mirage-shield` v0.1.0 (55/55 passing `pytest` verification suite, PEP 578 `sys.addaudithook` integration, 9 white-box audit findings remediated in `SECURITY_AUDIT.md`)

---

## 1. Executive Summary & Problem Statement

In 2026, publicly documented autonomous AI cyberattacks—including LLM-assisted zero-day logic exploits (GTIG), seconds-to-root autonomous intrusion chains (DIVD/Zammad), multi-agent penetration campaigns (AWS Cairn), and Model Context Protocol (MCP) Tool Poisoning / Rug Pull attacks—demonstrated that human-speed incident response and probabilistic text guardrails are structurally insufficient.

Existing open-source AI runtime guardrails suffer from three systemic limitations:
1. **Latency & Probabilistic Drift (NeMo Guardrails, Meta LlamaFirewall):** ML/LLM-based prompt classifiers and reasoning auditors add 10–500 ms per step, remain vulnerable to zero-width Unicode smuggling (`\u200b`, `\ufeff`, `\u202e`) and indirect prompt injection, and require application-level SDK refactoring.
2. **Adoption Friction & Static Blind Spots (ThirdKey OATS, Invariant MCP-scan):** Compile-time typestate contracts require rewriting existing agents, while protocol-only MCP scanners remain blind to host-level Python syscalls (`open`, `subprocess`, `socket`) and Confused Deputy / Goal Drift inside authenticated sessions.
3. **Zero-Cost Attacker Pivoting:** Returning a plain hard-block error lets autonomous attackers pivot to the next target or exploit vector with negligible compute or token cost.

**`mirage-shield`** addresses all three gaps by introducing a **Zero-Code Drop-in** runtime defense middleware that enforces deterministic cryptographic capability tokens, causal taint tracking, and asymmetric open-source Tarpit containment in **under 0.5 ms**.

---

## 2. Technical Architecture & Empirical Evidence (Current Prototype)

`mirage-shield` is already implemented and verified as a working Python package (`pyproject.toml`, `mirage-shield` CLI) comprising three decoupled layers:

1. **Zero-Code Execution-Boundary Chokepoint (`dropin_shield.py`, `sitecustomize.py`, `mcp_proxy.py`):**
   - Automatically hooks `builtins.open`, `io.open`, `subprocess.Popen`, `os.system`, and `socket.connect` at Python startup without modifying target source code.
   - Wraps MCP JSON-RPC 2.0 `stdio`/HTTP transports with canonical SHA-256 `tools/list` schema pinning (`mcp_lock.json`) and recursive `tools/call` argument inspection.
2. **Capability-Based Security & Causal Taint Gate (`capability_guard.py`):**
   - `StrictCanonicalizer` rejects zero-width Unicode smuggling and non-canonical `..` path traversal prior to execution.
   - `CapabilityTokenManager` verifies one-time rolling `HMAC-SHA256(secret, session_id | action | sha256(target) | nonce | ts)` tokens issued out-of-band outside the LLM context, eliminating unsigned ("naked") calls, replays, and target-mismatch abuse.
   - `CausalTaintTracker` flags Goal Drift (`GOAL_DRIFT_TAINT`) whenever a session accesses a sensitive boundary within 2 steps of reading an untrusted external source—even when holding a valid signed token.
3. **Open-Core Control Plane & Asymmetric Tarpit Fusion (`crypto_policy.py`, `sinkhole_daemon.py`, `tarpit_adapters.py`, `auto_hardener.py`):**
   - Enforces Ed25519 Fail-Closed policy verification, client-side `LocalPrivacyRedactor` scrubbing prior to telemetry transmission, server-side private-seed procedural traps (isolating GPLv3 Beelzebub/Canarytokens across out-of-process HTTP/TCP boundaries with MIT fallbacks), SHA-256 hash-chained `central_forensics.jsonl`, and an `AutoHardener` pipeline gated by a benign regression check (`Scenario_E`).

### Verified Quantitative Results (100% Local Reproducible Benchmarks)
- **Automated Test Coverage:** **55 / 55 `pytest` tests passing** (0 warnings, including 13 white-box security audit regressions `AUD-01`–`AUD-09` in `SECURITY_AUDIT.md`), plus a live stdio MCP subprocess E2E demo (`examples/mcp_live_demo.py`) verifying normal execution, Goal Drift isolation, Rug Pull blocking, and `CHAIN_VERIFIED: True`.
- **Exhaustive State-Transition Wargame (`wargame_verifier.py`):** **288 / 288 (100.0%)** adversarial state paths across 6 stages (including Multi-Agent Knowledge-Graph Handoff, Session-Swapping, Action-Escalation, and Multi-Hop Pivoting) converged to `BLOCKED`/`TRAPPED` with **0 compromised states** and **`0.0265 ms`** mean verification latency.
- **Competitive Baseline Benchmark (`benchmark_vs_baselines.py`):** Achieved **5/5 (100.0%)** defense rate vs. **0/5 (0.0%)** for Text/Regex and **1/5 (20.0%)** for Stateless Allowlist, at **`0.0119–0.0127 ms`** benign verification latency while forcing **7,917+ virtual pivot tokens** per blocked vector (**145.5×** Stateless Allowlist).
- **5×5 Tarpit Ablation (`benchmark_fusion.py`):** Full fusion scored **95.71 / 100** (vs. 66.66 baseline), achieving **100.0% context window saturation** across all 4 attack scenarios (23,684 avg virtual tokens) at **`0.3196 ms`** benign latency and **0 false positives**.

---

## 3. Three-Month Development Roadmap & Milestones

| Phase | Timeline | Core Deliverables | Objective Verification Criteria |
| :--- | :---: | :--- | :--- |
| **Milestone 1: Kernel & Native Extension Hardening** | Month 1 | Optional Linux eBPF/LSM & Windows ETW sidecar sensor to close `ctypes`/C-extension direct-syscall bypasses; hardened Docker Compose stack for live `iocaine`, `Endlessh`, and `Beelzebub` sidecars. | Cross-layer integration tests proving C-extension `open()`/`connect()` bypasses are caught alongside Python hooks with `< 1.0 ms` p99 benign latency. |
| **Milestone 2: Multi-Language Drop-in & MCP SSE/Streamable-HTTP** | Month 2 | Node.js/TypeScript `--require` preload shim mirroring `sitecustomize.py`; production MCP Streamable-HTTP & SSE proxy with OAuth/mTLS client attestation and OWASP Agentic Top 10 (`ASI01`–`ASI10`) compliance reporter. | End-to-end test suite covering Python + Node.js MCP servers, zero-downtime `AUDIT` → `ENFORCE` policy promotion, and automated compliance JSON/HTML reports. |
| **Milestone 3: Public Release, Security Audit & Reproducible Artifact** | Month 3 | PyPI / npm package release, third-party adversarial red-team audit report, reproducible benchmark container + Zenodo DOI archival artifact, and operator documentation. | Independent audit remediation verified with 0 critical/high findings; public v1.0.0 release with reproducible CI/CD benchmark artifacts. |

---

## 4. Public Good Impact & Sustainability

All client-side runtime hooks, capability verifiers, MCP proxy wrappers, OWASP Agentic Top 10 mappings, and reproducible benchmarks remain permanently open-source under the **MIT License**, enabling developers, universities, and small-to-medium enterprises to protect existing AI agents against machine-speed autonomous threats without rewriting application code or paying per-token LLM guardrail fees.
