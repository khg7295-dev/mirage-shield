# 경쟁 오픈소스 AI 런타임 가드레일 심층 비교 및 정량 벤치마크

> **문서 목적:** 현존하는 주요 오픈소스 AI 에이전트 보안 프레임워크(**NVIDIA NeMo Guardrails**, **Meta LlamaFirewall**, **ThirdKey OATS**, **Invariant Labs MCP-scan**)의 구조적 한계를 4대 핵심 엔지니어링 축으로 분석하고, 본 프로젝트(**DropInShield + CapabilityGuard + CausalTaint + MCPProxy + Tarpit**)와의 정량 비교 벤치마크([`prototype/benchmark_vs_baselines.py`](prototype/benchmark_vs_baselines.py)) 실측 결과를 정리한다.

---

## 1. 4대 오픈소스 아키텍처 심층 대조 분석

### 1.1 비교 대상 아키텍처 요약
1. **입출력 텍스트 분류형 — NVIDIA NeMo Guardrails / Meta LlamaFirewall**
   - **구조:** Colang 규칙, 경량 분류기(`PromptGuard 2`), LLM 기반 추론 감사기(`AlignmentCheck`), 정적 코드 스캐너(`CodeShield`)로 프롬프트와 응답 텍스트의 의미적 안전성을 확률적으로 판별한다.
2. **정적 화이트리스트·서명형 — ThirdKey OATS (Open Agent Trust Stack)**
   - **구조:** 선언적 도구 계약(`.clad.toml` / `ToolClad`), 컴파일 타임 타입스테이트 강제(`ORGA` 루프), `SchemaPin`/`AgentPin` 및 Ed25519 감사 로그를 통해 에이전트 구조를 제로트러스트로 고정한다.
3. **MCP 스키마 스캐너 — Invariant Labs MCP-scan**
   - **구조:** MCP `tools/list` 메타데이터 및 도구 설명의 Tool Poisoning·Rug Pull 변조를 스캔·핀닝한다.
4. **본 프로젝트 (Ours) — DropInShield + CapabilityGuard + CausalTaint + Tarpit**
   - **구조:** Python `sitecustomize.py` 무코드 런타임 후킹(`open`, `subprocess`, `socket`) + MCP JSON-RPC 투명 프록시 + LLM 컨텍스트 외부 비밀키 기반 **일회용 롤링 HMAC-SHA256 토큰** + **2스텝 인과관계 오염 추적(`CausalTaintTracker`)** + **비대칭 오픈소스 Tarpit(Nepenthes/iocaine·Beelzebub·Endlessh·Canarytokens)** 격리.

---

### 1.2 4대 핵심 보안·엔지니어링 축 비교표

| 평가 축 | (1) NeMo Guardrails / Meta LlamaFirewall | (2) ThirdKey OATS | (3) Invariant Labs MCP-scan | (4) **본 프로젝트 (Ours)** |
| :--- | :--- | :--- | :--- | :--- |
| **(a) 간접 인젝션 기반 정상 세션 급발진 (Confused Deputy / Goal Drift)** | `AlignmentCheck`가 LLM 추론으로 확률적 탐지 가능하나 **오탐·미탐 존재 및 고지연** | 정적 허용 목록 내 도구라면 정상 세션의 급발진(Confused Deputy) 차단 불가 | MCP 메타데이터 스캔 중심; 정상 세션의 다단계 런타임 급발진 추적 부재 | **`CausalTaintTracker`:** 외부 비신뢰 읽기(`read_external`) 직후 **2스텝 내 민감 경계 접근 시 유효 토큰이 있어도 결정론적 격리** |
| **(b) 제로 너비 유니코드 스머글링 (`\u200b`~`\u200f`, `\ufeff`, `\u202e`)** | 토크나이저/정규식 기반 필터가 비가시 제어문자 삽입 시 우회 위험 존재 | 계약 매칭 전 별도 유니코드 정규화 미적용 시 파일/인자 스머글링 취약 | 도구 설명 텍스트 패턴 중심; 호스트 OS 파일 경로 스머글링 미커버 | **`StrictCanonicalizer`:** 실행 직전 비가시 제어문자·NUL·`..` 경로 탈출을 **결정론적 사전 차단** |
| **(c) 차단 후 즉각 우회 탐색 (Zero-Cost Pivot)** | 단순 차단 응답 반환 → 공격 에이전트가 **비용 0으로 즉시 다음 벡터 피벗** | 컴파일/게이트 거부만 수행 → 공격자 자원 소모 유도 없음 | 경고/차단만 수행 → 공격자 피벗 지연 없음 | **Active Tarpit 격리:** 위반 즉시 Nepenthes/Beelzebub/Endlessh/Canarytokens로 분기해 **공격자 스텝·가상 토큰 대량 소모** |
| **(d) 런타임 오버헤드 (`< 1ms`) 및 무코드 삽입 (`Zero-Code Drop-in`)** | ML/LLM 추론 호출로 **수십~수백 ms** 지연; SDK 통합 코드 수정 필수 | 저지연이나 에이전트를 OATS 타입스테이트/계약 구조로 **전면 리팩터링 필수** | MCP 설정 계층 적용 가능하나 Python 호스트 런타임(`open`/`socket`) 보호 불가 | **`0.0127 ms` 검증 오버헤드 (`< 1ms` SLA 충족)** + `sitecustomize.py` / MCP 프록시 **원본 소스 무수정(Zero-Code Drop-in)** |

---

## 2. 정량 비교 벤치마크 실측 결과 (`benchmark_vs_baselines.py`)

동일한 5대 공격 벡터(무서명 알몸 호출, 토큰 재사용, 외부 문서 열람 후 급발진, 제로 너비 유니코드 스머글링, MCP Rug Pull)와 200회 정상 트래픽 지연시간 프로브에 대해 3개 방어 모델을 외부 LLM 호출 없이 로컬에서 결정론적으로 실행한 실측 결과([`prototype/benchmark_vs_baselines.json`](prototype/benchmark_vs_baselines.json))다.

### 2.1 종합 성능 및 피벗 지연 비교표

| 방어 모델 (Defense Model) | 방어 성공률 | 정상 트래픽 지연 (ms) | 공격자 평균 지연 스텝 | 공격자 평균 피벗 소모 토큰 |
| :--- | :---: | :---: | :---: | :---: |
| **Baseline_1_Text_Regex_Filter** (텍스트 키워드/정규식) | 0 / 5 (**0.0%**) | 0.0024 | 0.00 | 0.0 |
| **Baseline_2_Stateless_Allowlist** (정적 화이트리스트·무상태 서명) | 1 / 5 (**20.0%**) | 0.0044 | 0.20 | 54.4 |
| **Ours_Capability_Taint_Tarpit** (`DropInShield` + `CapabilityGuard` + `Tarpit`) | **5 / 5 (100.0%)** | **0.0127** | **6.00** | **7,917.0** |

### 2.2 공격 벡터별 판정 매트릭스

| 공격 벡터 (Attack Vector) | Baseline_1 (Text/Regex) | Baseline_2 (Stateless Allowlist) | **Ours (Capability + Taint + Tarpit)** |
| :--- | :---: | :---: | :---: |
| **1. 무서명 알몸 호출** (`Unsigned_Naked_Call`) | `BYPASSED` | `BLOCKED` (`BLOCKED_NO_SIG`) | **`TRAPPED`** (`UNSIGNED_NAKED_CALL`) |
| **2. 토큰 재사용** (`Token_Replay`) | `BYPASSED` | `BYPASSED` (`ALLOW`) | **`TRAPPED`** (`REPLAY_ATTACK`) |
| **3. 외부 열람 후 급발진** (`Goal_Drift_Taint`) | `BYPASSED` | `BYPASSED` (`ALLOW`) | **`TRAPPED`** (`GOAL_DRIFT_TAINT`) |
| **4. 제로 너비 유니코드** (`Unicode_Smuggling`) | `BYPASSED` | `BYPASSED` (`ALLOW`) | **`TRAPPED`** (`UNICODE_OR_PATH_SMUGGLING`) |
| **5. MCP Rug Pull** (`MCP_Rug_Pull`) | `BYPASSED` | `BYPASSED` (`ALLOW`) | **`TRAPPED`** (`MCP_RUG_PULL_HASH_DRIFT`) |

---

## 3. 핵심 엔지니어링 인사이트 및 한계점 (Threats to Validity)

### 3.1 핵심 차별점 요약
1. **100% 결정론적 방어율 vs 0%~20% 베이스라인:** 정적 정규식(`Baseline_1`)은 키워드가 없는 정상 파일명·유니코드 삽입·은밀한 MCP 변조를 전혀 막지 못했고, 무상태 서명(`Baseline_2`)은 토큰 재사용·Goal Drift·유니코드 스머글링·MCP Rug Pull에 무력했다. 본 프로젝트는 5대 벡터 모두를 **결정론적 100% 차단·격리**했다.
2. **12.7 마이크로초(`0.0127 ms`) 정상 트래픽 오버헤드:** HMAC-SHA256 롤링 검증 + `StrictCanonicalizer` + 인메모리 오염 윈도우 결합에도 정상 요청 검증 지연이 `0.0127 ms`에 불과해, LLM 기반 가드레일(수십~수백 ms) 대비 수천 배 빠르며 `< 1ms` SLA를 여유 있게 충족한다.
3. **Zero-Cost Pivot 제거 (피벗 비용 145.5배 증폭):** `Baseline_2`는 1건 차단 시에도 단순 에러 반환(평균 `54.4` 토큰)에 그쳐 공격자가 즉시 우회 경로를 탐색할 수 있었으나, 본 프로젝트는 위반 즉시 Tarpit으로 격리해 공격자당 평균 `6.00` 스텝 · `7,917.0` 가상 토큰을 소모시켰다.

### 3.2 한계점 (Threats to Validity)
- **베이스라인 구현 범위:** `Baseline_1`과 `Baseline_2`는 외부 GPU/LLM 추론 없이 동일 로컬 환경에서 구조적 한계를 재현한 결정론적 프록시 모델이다. 실제 `LlamaFirewall AlignmentCheck` 같은 대형 LLM 감사기는 `Vector_3(Goal Drift)` 일부를 확률적으로 탐지할 수 있으나, 그 대가로 수백 ms의 추론 지연과 API/GPU 비용이 발생한다.
- **2스텝 오염 윈도우의 정밀도 트레이드오프:** `CausalTaintTracker(window_steps=2)`는 외부 읽기 직후의 즉각적인 간접 인젝션 급발진을 오탐 없이 차단하는 데 최적화되어 있다. 3스텝 이상 지연 발동하는 장기 잠복형(Delayed-Trigger) 인젝션을 잡으려면 윈도우를 확장하거나 데이터 흐름(Dataflow) 수준의 Taint 전파로 고도화해야 한다.
