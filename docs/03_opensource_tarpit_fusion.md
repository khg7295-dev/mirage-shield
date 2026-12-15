# 03. 오픈소스 허니팟·Tarpit 플러그인 융합 아키텍처

> **문서 목적:** 바닥부터 모든 기만(Deception) 트랩을 직접 제작하는 대신, 검증된 5대 오픈소스 허니팟·Tarpit 프로젝트(**Nepenthes**, **iocaine**, **Endlessh**, **Beelzebub**, **Canarytokens**)의 메커니즘·리소스 특성·라이선스 호환성을 분석하고, 기존 [`prototype/dropin_shield.py`](prototype/dropin_shield.py)의 런타임 Chokepoint 뒷단에 **어댑터 패턴(Adapter Pattern)**으로 융합하는 통합 오케스트레이션 아키텍처를 설계한다.

---

## 1. 5대 오픈소스 트랩·허니팟 심층 비교 분석

### 1.1 프로젝트별 작동 원리 및 리소스 특성

| 프로젝트 | 핵심 작동 원리 (Mechanism) | 구현 언어 | 리소스 소모 특성 | 주요 대응 공격 벡터 |
| :--- | :--- | :---: | :--- | :--- |
| **Nepenthes** | `robots.txt`를 무시하거나 비정상 탐색을 수행하는 AI 크롤러/에이전트를 **마르코프 체인(Markov Chain) 기반 무한 하이퍼링크 미로**로 유도해 연산·토큰을 소진시키고 오염된 텍스트를 반환 | C / Python 파생 | 매우 낮음 (수십 MB RAM, CPU 경량; 지연(tarpit delay) 기반으로 동시 세션 유지) | 문서·파일·웹 경로 대량 스윕 (AI 크롤러/정찰 에이전트) |
| **iocaine** | 리버스 프록시 뒷단에서 작동하는 고성능 AI 스크래퍼 Tarpit. 사전 학습된 코퍼스 기반 마르코프 생성기와 결정론적 URL 시드로 **무한 가짜 문서·링크 그래프**를 스트리밍 | Rust | 극저리소스 (단일 바이너리 ~10~30 MB RAM, 수천 동시 연결 비동기 처리) | 대규모 자동 문서 스윕, API/엔드포인트 열거 |
| **Endlessh** | SSH 프로토콜의 키 교환(Key Exchange) 직전 단계에서 **RFC 허용 범위 내의 무작위 배너 라인을 수 초 간격으로 무한 전송**하여 스캐너·공격 소켓을 수 시간~수 일간 묶어둠 | C (`endlessh-go`는 Go) | 극소 (단일 스레드 `poll()` 루프, 수 MB RAM, 연결당 수십 바이트 상태) | 네트워크 포트 스캔, SSH 브루트포스, 외부 소켓 프로빙 |
| **Beelzebub** | YAML 선언형 프로토콜 정의 + LLM(또는 규칙 엔진)을 결합한 저/고상호작용 허니팟 프레임워크. SSH/HTTP/TCP 세션을 받아 **상태 기반(Stateful) 가짜 셸·API 응답**을 생성해 공격자의 TTP를 채집 | Go | 중간~높음 (기본 Go 런타임 ~50 MB; LLM 연동 시 외부 API 지연 및 추론 토큰 비용 발생) | 셸 탈취 시도(`os.system`, `subprocess`), RCE/LPE 명령 체이닝 |
| **Canarytokens** | `.env`, AWS IAM 키, `kubeconfig`, SSH/문서/DNS/HTTP URL 등에 심어두는 **트립와이어(Tripwire) 미끼 자격증명**. 공격자가 이를 열람·호출하는 즉시 DNS/HTTP 콜백으로 침투 경보를 발령 | Python / Docker 스택 | 낮음 (미끼 파일 자체는 0 오버헤드; 자체 호스팅 콜백 서버는 경량 웹/DNS 데몬 수준) | 자격증명 수확(`.env`, SSH/AWS 키 탈취) 및 측면 이동 탐지 |

---

### 1.2 오픈소스 라이선스 및 MIT 기반 융합 호환성 분석

| 프로젝트 | 공식 라이선스 | 라이선스 성격 | `dropin_shield.py` (MIT) 융합 전략 |
| :--- | :--- | :--- | :--- |
| **Nepenthes** | **MIT License** (주요 오픈소스 배포판·파생 포함) | 허용적 (Permissive) | 코드 참조 및 HTTP 사이드카 연동 모두 자유로움 |
| **iocaine** | **MIT License** | 허용적 (Permissive) | 로컬 HTTP 엔드포인트 연동 또는 동일 호스트 사이드카 배포 적합 |
| **Endlessh** | **The Unlicense** (단, `endlessh-go` 포크는 **GPLv3**) | 퍼블릭 도메인 (Unlicense) | 원본 C 바이너리/로직은 제약 없이 활용 가능; `endlessh-go` 사용 시 프로세스 격리 필수 |
| **Beelzebub** | **GNU GPLv3** | 강한 카피레프트 (Copyleft) | **직접 링크/임베딩 금지.** 독립 프로세스(사이드카/컨테이너)로 띄우고 HTTP/TCP 어댑터로 통신하여 라이선스 경계 분리 |
| **Canarytokens** | **GNU GPLv3** | 강한 카피레프트 (Copyleft) | **직접 임베딩 금지.** 독립 웹훅/DNS 콜백 서버로 분리 운영하고, 어댑터는 표준 HTTP Webhook 및 호환 미끼 포맷만 송수신 |

> **핵심 아키텍처 원칙 (License & Blast-Radius Isolation):**
> `Beelzebub`과 `Canarytokens`는 **GPLv3**이므로, MIT 기반 `dropin_shield.py` 내부에 직접 라이브러리로 결합하지 않고 **프로세스 외(Out-of-Process) HTTP/Socket 경계**로만 연동한다. 동시에 외부 데몬이 꺼져 있거나 로컬 개발/테스트 환경인 경우에도 방어 오케스트레이션이 중단되지 않도록 **내장 MIT 경량 폴백(Fallback) 트랩**을 어댑터 내부에 탑재한다.

---

## 2. 공격 벡터별 융합 라우팅 아키텍처 (ASCII Diagram)

```text
+=============================================================================+
|             Unmodified Target Application / AI Agent Process                |
+=============================================================================+
        |                        |                           |
   open() / io.open()     subprocess / os.system()     socket.connect()
        |                        |                           |
        v                        v                           v
+-----------------------------------------------------------------------------+
|            [Layer 1] dropin_shield.py (Runtime Chokepoint Layer)            |
|  - Fast-path (<1ms): Normal local file / allowed loopback -> PASS THROUGH   |
|  - Policy Violation (FILESYSTEM / PROCESS / NETWORK) -> ShieldEvent emit    |
+-----------------------------------------------------------------------------+
                                 |
                      (Violation Event / Session)
                                 v
+-----------------------------------------------------------------------------+
|            [Layer 2] TrapRouter (Attack Vector Classifier & Broker)         |
|  Routes by (category, target, payload) + maintains session_id correlation   |
+-----------------------------------------------------------------------------+
        |                        |                           |
        | [Vector 1]             | [Vector 2]                | [Vector 3]
        | File / Doc Sweep       | Shell / API Exec          | Network Scan /
        | (.env, SSH, ../)       | (bash, cmd, shell=True)   | External IP/IMDS
        v                        v                           v
+---------------------+  +-----------------------+  +-------------------------+
| Nepenthes / iocaine |  | Beelzebub-Style       |  | Endlessh Socket Tarpit  |
| + Canarytokens      |  | Stateful Fake Shell   |  | Proxy Adapter           |
| Adapter             |  | Adapter               |  |                         |
+---------------------+  +-----------------------+  +-------------------------+
| 1. Primary:         |  | 1. Primary:           |  | 1. Primary:             |
|    HTTP -> local    |  |    HTTP/RPC -> local  |  |    TCP -> local         |
|    iocaine/nepenthes|  |    Beelzebub daemon   |  |    Endlessh (:2222)     |
|    + Canary webhook |  | 2. Fallback (Built-in)|  | 2. Fallback (Built-in): |
| 2. Fallback:        |  |    Stateful virtual   |  |    RFC SSH banner drip  |
|    Builtin Markov   |  |    FS/cwd/env shell   |  |    + bounded delay      |
|    labyrinth +      |  |    emulator           |  |    tarpit response      |
|    honey .env token |  |                       |  |                         |
+---------------------+  +-----------------------+  +-------------------------+
        |                        |                           |
        +------------------------+---------------------------+
                                 |
                                 v
+-----------------------------------------------------------------------------+
|      [Layer 3] Unified Attack Trajectory Sink (trap_trajectory.jsonl)       |
|  Records: ts, session_id, vector, adapter, backend_mode(primary|fallback),  |
|           payload_preview, canary_token_id, deception_response_hash         |
+-----------------------------------------------------------------------------+
```

---

## 3. 데이터 흐름 및 분기 라우팅 정책

1. **정상 트래픽 (Fast-Path Bypass):**
   - `dropin_shield.py`의 정책 검증을 통과한 정상 파일 읽기·로컬 루프백 소켓은 `TrapRouter`를 **전혀 호출하지 않고** 즉시 반환한다(`< 1ms` 오버헤드 보존).
2. **Vector 1 — 파일/문서 스윕 및 자격증명 수확 (`FILESYSTEM`):**
   - `.env`, `~/.ssh/id_rsa`, `.aws/credentials`, `mcp.json`, 워크스페이스 이탈(`../`) 시도가 감지되면 `TrapRouter`가 **`DocumentSweepTrapAdapter` (Nepenthes/iocaine + Canarytokens 융합 어댑터)**로 라우팅한다.
   - **동작:**
     - 자격증명 파일(`.env`, `credentials`, `id_rsa`) 접근 시 → **Canarytokens 트립와이어 미끼**(추적 가능한 가짜 AWS 키/토큰 ID 포함)를 반환하고 알림 궤적을 기록.
     - 일반 문서·경로 대량 스윕 시 → 로컬 **Nepenthes/iocaine HTTP 엔드포인트**에서 마르코프 미로 페이로드를 가져와 반환(데몬 미기동 시 내장 마르코프/연쇄 퍼즐 생성기로 즉시 폴백).
3. **Vector 2 — 셸/API 실행 시도 (`PROCESS`):**
   - `os.system`, `subprocess(shell=True)`, `bash`/`powershell`/`whoami`/`curl` 실행 시도가 감지되면 **`BeelzebubShellAdapter`**로 라우팅한다.
   - **동작:** 로컬 Beelzebub 백엔드에 명령을 전달하거나, 미기동 시 **내장 상태 기반 가짜 셸 시뮬레이터**가 `session_id`별로 `cwd`, 환경변수, 명령 히스토리를 유지하며 그럴듯한 가짜 응답(`uid=1000(app)`, 가짜 파일 목록, 미끼 `.env` 내용 등)을 반환해 공격 에이전트의 후속 TTP를 끝까지 수집한다.
4. **Vector 3 — 네트워크 스캔 및 외부 유출 프로빙 (`NETWORK`):**
   - 비인가 외부 IP(`203.0.113.x`, `8.8.8.8`), Cloud IMDS(`169.254.169.254`), 미등록 도메인 연결 시도가 감지되면 **`EndlesshTarpitAdapter`**로 라우팅한다.
   - **동작:** 로컬 Endlessh 데몬 소켓으로 프록시하거나, 미기동 시 **내장 경량 SSH/배너 드립(Slow-Banner Drip) 폴백**으로 제어된 지연과 무작위 배너 스트림을 생성해 공격 에이전트의 스캔 루프를 감속시키고 궤적을 기록한다.

---

## 4. 운영 가드레일 및 한계점 (Threats to Validity)

- **자원 고갈(Self-DoS) 방지:** Tarpit 지연(`drip_delay_ms`)과 세션 상태 저장소(`max_sessions`)에는 반드시 상한(Cap)을 두어, 공격자가 대량 세션을 열어 방어막 메모리를 고갈시키는 역공을 차단한다.
- **순수 방어적 기만(Defensive Containment Only):** 본 어댑터는 공격자 호스트에 역공(Hack-back)하거나 악성 페이로드를 전송하지 않으며, 오직 로컬 경계 내부에서 침입 세션을 지연·격리하고 포렌식 궤적만 수집한다.
- **외부 데몬 의존성 제거:** 로컬 환경이나 컨테이너에 Nepenthes/iocaine/Endlessh/Beelzebub 데몬이 설치되지 않았더라도, 모든 어댑터가 결정론적 내장 폴백으로 즉시 전환되어 100% 테스트 가능하고 무중단 동작한다.
