# OWASP Top 10 for Agentic Applications (2026) 통제 매핑 (`mirage-shield`)

> **문서 목적:** OWASP GenAI Security Project가 발표한 **OWASP Top 10 for Agentic Applications 2026 (`ASI01`~`ASI10`)** 표준 위협 분류에 대해, 본 프로젝트(`mirage-shield`)의 각 방어 모듈이 제공하는 **결정론적 기술 통제(Deterministic Controls)**와 **자동화 검증 테스트(`pytest`)**를 1:1로 매핑한다.

---

## 1. 핵심 방어 대상 매핑 (`ASI01` · `ASI02` · `ASI03` · `ASI04` · `ASI05` · `ASI07`)

| OWASP 2026 ID | 위협 명칭 | `mirage-shield` 담당 모듈 | 결정론적 기술 통제 방식 | 검증 테스트 (`pytest` / E2E) |
| :--- | :--- | :--- | :--- | :--- |
| **ASI01** | **Agent Goal Hijack** (에이전트 목표 하이재킹 / 간접 프롬프트 인젝션) | `capability_guard.py` (`CausalTaintTracker`) + `mcp_proxy.py` + `tarpit_adapters.py` | 세션이 외부 비신뢰 소스(`read_external`, `fetch_url`)를 읽은 직후 **2스텝 이내에 민감 경계에 접근하면 유효한 서명 토큰이 있어도 `GOAL_DRIFT_TAINT`로 판정**해 Tarpit/싱크홀로 격리 | `test_capability_guard.py::test_causal_taint_goal_drift_blocks_even_valid_token_and_traps`, `examples/mcp_live_demo.py` |
| **ASI02** | **Tool Misuse and Exploitation** (도구 오남용 및 파라미터 인젝션) | `mcp_proxy.py` + `capability_guard.py` (`StrictCanonicalizer`) + `dropin_shield.py` | `tools/call` 인자 재귀 검증(경로 탈출 `../`, 민감 파일 `.env`/SSH, 셸 인젝션 `; && \| $()`, Cloud IMDS `169.254.169.254`) 및 **제로 너비 유니코드(`\u200b`~`\u200f`, `\ufeff`, `\u202e`) 스머글링 사전 차단** | `test_opencore_system.py::test_mcp_proxy_detects_rug_pull_poisoning_and_routes_to_sinkhole`, `test_capability_guard.py::test_zero_width_unicode_smuggling_blocked_and_trapped` |
| **ASI03** | **Identity and Privilege Abuse** (자격증명·권한 오남용 및 재사용) | `capability_guard.py` (`CapabilityTokenManager`) + `dropin_shield.py` + `tarpit_adapters.py` (`CanaryTokenGenerator`) | LLM 컨텍스트 외부 비밀키 기반 **일회용 롤링 HMAC-SHA256 토큰**(Nonce + Timestamp + `sha256(target)`) 강제. 미서명(`UNSIGNED_NAKED_CALL`), 재사용(`REPLAY_ATTACK`), 대상 불일치(`TARGET_MISMATCH`) 즉시 차단 + `.env`/SSH/AWS 키 접근 시 Canarytoken 미끼 발급 | `test_capability_guard.py::test_unsigned_naked_call_diverted_to_tarpit`, `test_replay_attack_and_target_mismatch_blocked_to_tarpit`, `test_shield.py::test_blocks_sensitive_files_deterministically` |
| **ASI04** | **Agentic Supply Chain Vulnerabilities** (MCP Rug Pull · Tool Poisoning · 정책 변조) | `mcp_proxy.py` (`compute_tool_schema_hash`) + `crypto_policy.py` (Ed25519) | `tools/list` 도구별 `(name, description, inputSchema)` **SHA-256 핀닝(`mcp_lock.json`)**으로 세션 중반 Rug Pull 및 Tool Poisoning 차단. 보안 정책 파일(`shield_policy.json`)에 **Ed25519 비대칭 서명 검증(Fail-Closed)** 강제 | `test_opencore_system.py::test_ed25519_policy_signing_and_fail_closed_tamper_rejection`, `test_mcp_proxy_detects_rug_pull_poisoning_and_routes_to_sinkhole`, `examples/mcp_live_demo.py` |
| **ASI05** | **Unexpected Code Execution (RCE)** (비인가 셸·하위 프로세스 실행) | `dropin_shield.py` (`subprocess.Popen`, `os.system` 후킹) + `tarpit_adapters.py` (`BeelzebubShellAdapter`) | `shell=True`, `os.system`, 비인가 셸/네트워크 바이너리(`bash`, `powershell`, `curl`, `rclone` 등) 실행을 Python 런타임 최하단에서 차단하고 **상태 기반 가짜 셸(Beelzebub 어댑터)**로 격리 | `test_shield.py::test_blocks_os_system_and_shell_true`, `test_blocks_unauthorized_binary_exec`, `test_fusion_routing.py::test_shell_hijack_routes_to_beelzebub_stateful_shell` |
| **ASI07** | **Insecure Inter-Agent Communication** (에이전트·컨트롤 플레인 간 비인증 통신 및 프라이버시 유출) | `capability_guard.py` + `crypto_policy.py` (`LocalPrivacyRedactor`) + `sinkhole_daemon.py` (`verify_forensic_chain`) | 도구·에이전트 호출별 서명 검증(`session_id` 바인딩), 중앙 싱크홀 전송 전 **클라이언트 측 로컬 민감정보 자동 마스킹**, 중앙 포렌식 로그(`central_forensics.jsonl`)에 **SHA-256 해시 체인(`prev_hash` / `entry_hash`)** 적용해 감사 무결성 보장 | `test_opencore_system.py::test_local_privacy_redaction_scrubs_sensitive_data_before_transmission`, `test_forensic_hash_chain_verification_and_tamper_detection` |

---

## 2. 기타 OWASP Agentic Top 10 항목 커버리지 현황 (투명한 범위 명시)

| OWASP 2026 ID | 위협 명칭 | 커버리지 수준 | 설명 및 보완 권고 |
| :--- | :--- | :---: | :--- |
| **ASI06** | Memory & Context Poisoning | 부분 대응 | `MCPTransparentProxy`가 `tools/list`·`tools/call` 주입을 차단하고 `CausalTaintTracker`가 오염 직후 급발진을 차단하나, 장기 벡터 DB(RAG) 내부 메모리 오염 정화는 별도 RAG 검증 계층과 병행 필요 |
| **ASI08** | Cascading Failures | 간접 대응 | `AutoHardener`의 `Scenario_E` 오탐 회귀 게이트가 불량 보안 규칙의 전파를 차단하고, `DropInShield`의 `DROPIN_SHIELD_DISABLE=1` 서킷 브레이커로 긴급 복구 지원 |
| **ASI09** | Human-Agent Trust Exploitation | 간접 대응 | `mcp_lock.json` 해시 핀닝과 `central_forensics.jsonl` 해시 체인으로 숨겨진 도구 변경·공격 궤적을 투명하게 노출 |
| **ASI10** | Rogue Agents | 적극 대응 | `DropInShield`(런타임 경계) + `CapabilityGuard`(무서명 차단) + `Combo_5_Full_Fusion`(비대칭 Tarpit 자원 고갈)으로 통제 이탈 에이전트를 호스트 내부에서 결정론적 격리 |
