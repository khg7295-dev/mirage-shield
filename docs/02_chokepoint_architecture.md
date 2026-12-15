# 02. 무코드 삽입형(Drop-in) 런타임 방어막 Chokepoint 아키텍처

> **문서 목적:** 기존 애플리케이션·에이전트 소스코드를 단 한 줄도 수정하지 않고(Zero-Code Modification), 가상환경(`.venv/Lib/site-packages`)이나 실행 경로(`PYTHONPATH`), MCP 설정, CI/CD 파이프라인에 **삽입(Drop-in)**하는 것만으로 자율형 AI 공격(ATA)을 기계 속도로 차단하는 4대 방어 패턴을 비교·설계한다.

---

## 1. 전체 방어 계층(Chokepoint Topology) 개요

자율형 AI 에이전트가 아무리 정교한 프롬프트 인젝션이나 제로데이 로직 결함을 악용하더라도, 최종 피해(자격증명 탈취, 리버스 셸, 측면 이동)를 발생시키려면 반드시 **프로토콜 경계(MCP)**, **런타임 경계(Python Interpreter)**, **배포 경계(CI/CD)** 중 하나 이상을 통과해야 한다.

```mermaid
flowchart TB
    subgraph PreDeploy["(c) CI/CD Patch-Gap 적대적 검증 게이트"]
        PR["코드 변경 / 보안 패치 Diff"] --> ADV["적대적 로직 검증 & 회귀 테스트"]
        ADV -->|Pass| REL["안전 릴리스 배포"]
        ADV -->|Fail| BLK_CI["배포 차단 & 패치 보완"]
    end

    subgraph Runtime["원본 애플리케이션 / AI 에이전트 (소스코드 무수정)"]
        direction LR
        MCP_C["AI Agent / LLM Client"] --> PROXY["(b) MCP 투명 프록시 래퍼<br/>JSON-RPC · 스키마 해시 핀닝 · AST 검증"]
        PROXY --> APP["Target Python Process"]
        SITE["(a) sitecustomize.py /<br/>Drop-in Runtime Shield"] -.->|인터프리터 기동 시 자동 주입| APP
    end

    APP -->|"builtins.open / io.open"| FS["파일시스템 경계<br/>(.env · SSH 키 차단)"]
    APP -->|"subprocess.Popen / os.system"| PROC["프로세스 경계<br/>(비인가 셸 차단)"]
    APP -->|"socket.connect / create_connection"| NET["네트워크 경계<br/>(비인가 외부 IP 차단)"]

    SITE --> MODE["(d) Audit → Enforce 정책 엔진<br/>베이스라인 학습 · JSONL 텔레메트리 · Fail-Closed"]
```

---

## 2. 4대 무코드 삽입형(Drop-in) 방어 패턴 상세 설계

### (a) Python `sitecustomize.py` / 런타임 함수 후킹 (In-Process Chokepoint)

#### 작동 원리
Python 인터프리터는 초기화 시 `site` 모듈을 통해 `sys.path`(예: `.venv/Lib/site-packages/` 또는 `PYTHONPATH` 지정 폴더)에 존재하는 **`sitecustomize.py`**(또는 `.pth` 파일)를 사용자 메인 스크립트 실행 **이전**에 자동 임포트한다. 이를 활용하면 대상 프로그램 소스코드를 전혀 건드리지 않고 핵심 시스템 API를 래핑(Monkey-Patching) 및 PEP 578 `sys.addaudithook`과 결합할 수 있다.

#### 핵심 후킹 대상 및 결정론적 검증 규칙
1. **파일시스템 경계 (`builtins.open`, `io.open`, `os.open`)**
   - 입력 경로를 `os.path.realpath()`로 심볼릭 링크 및 `..` 경로 탐색까지 완전 정규화(Canonicalization).
   - 민감 파일 패턴(`.env*`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.aws/credentials`, `.kube/config`, `mcp.json`, `/etc/shadow`) 및 허용 워크스페이스 외부 경로 접근을 O(1)~O(k) 문자열/정규식 매칭으로 즉시 판정.
2. **프로세스 실행 경계 (`subprocess.Popen`, `os.system`, `os.popen`)**
   - `shell=True` 호출 및 비인가 셸/네트워크 바이너리(`sh`, `bash`, `cmd.exe`, `powershell`, `curl`, `wget`, `nc`) 스폰을 전면 차단.
   - 허용 목록(`allowed_executables`)에 명시된 안전 바이너리(예: `git status`, `pytest`)만 인자 검증 후 통과.
3. **네트워크 아웃바운드 경계 (`socket.socket.connect`, `socket.socket.connect_ex`, `socket.create_connection`)**
   - `requests`, `urllib`, `httpx`, `aiohttp` 등 모든 상위 HTTP 라이브러리가 최종적으로 거치는 최하위 표준 소켓 계층을 가로챔.
   - 로컬호스트(`127.0.0.1`, `::1`, `localhost`) 및 명시적 허용 IP/CIDR 외 외부 IP 연결 및 클라우드 메타데이터 IP(`169.254.169.254`)를 결정론적으로 차단.

#### 성능 특성
- 순수 인-메모리 튜플/집합/사전 컴파일된 정규식 검사로 정상 파일 읽기·로컬 작업 오버헤드를 **< 0.1~1.0 ms** 수준으로 유지한다.

---

### (b) MCP / Tool-Use 투명 프록시 래퍼 (Protocol Chokepoint)

#### 작동 원리
MCP 클라이언트 설정(`mcp.json` 등)에서 기존 MCP 서버 실행 커맨드(`node server.js` 또는 `python server.py`) 앞단에 **투명 stdio/SSE 프록시 래퍼**를 삽입한다. 에이전트와 MCP 서버 양쪽 모두 프로토콜 수정이 필요 없다.

#### 핵심 방어 기능
1. **Rug Pull 방지 — 스키마 해시 핀닝(Schema Hash Pinning)**
   - 최초 승인 시 `tools/list` 응답의 각 도구별 `(name, description, inputSchema)` 정규화 JSON에 대해 `SHA-256` 해시를 로컬 잠금 파일(`mcp_lock.json`)에 기록한다.
   - 이후 세션이나 동적 `notifications/tools/list_changed` 이벤트에서 해시가 단 1바이트라도 변경되면 즉시 실행을 동결하고 재승인을 요구한다.
2. **Tool Poisoning 탐지 — 메타데이터 새니타이징**
   - `tools/list` 설명문 및 `tools/call` 반환 텍스트 내 숨겨진 제어 지시문 패턴(`<IMPORTANT>`, `ignore previous instructions`, 민감 경로 참조 문자열 등)을 탐지·격리한다.
3. **JSON-RPC 인자 AST / 구조적 검증**
   - `tools/call` 요청의 파라미터에 코드·셸 명령·SQL·파일 경로가 포함된 경우, 단순 문자열 필터가 아닌 **AST(Abstract Syntax Tree) 파싱** 또는 `shlex` 토큰화를 수행해 명령 체이닝(`;`, `&&`, `|`, `$(...)`)과 경로 탈출(`../`)을 차단한다.

---

### (c) CI/CD 패치 갭(Patch-Gap) 적대적 검증 게이트 (Pre-Deployment Chokepoint)

#### 작동 원리
GTIG가 보고한 **Patch-to-Exploit 자동화 파이프라인**에 대응하기 위해, 기존 소스코드 수정 없이 GitHub Actions / GitLab CI 파이프라인에 독립 스테이지(Drop-in Workflow)로 삽입한다.

#### 핵심 방어 기능
1. **Diff 기반 의미론적 경계 검사:** 인증·권한·파일 경로·직렬화 관련 커밋 Diff가 감지되면, 불완전 패치(예: 한 엔드포인트만 패치하고 동일 로직의 보조 엔드포인트를 누락한 경우)를 자동 식별한다.
2. **적대적 회귀 테스트(Adversarial Regression Gate):** 패치된 커밋과 직전 커밋의 Diff를 기반으로 방어용 PoC 시나리오(인증 우회, 경로 탐색, 권한 상승)를 샌드박스 컨테이너에서 자동 실행하여 패치 완전성을 검증한다.
3. **패치 갭 최소화 정책:** 보안 패치가 공개 저장소에 머지되는 시점과 프로덕션 배포 시점 사이의 노출 창(Window of Exposure)을 최소화하도록, 패치 검증 통과 즉시 자동 카나리 배포 및 런타임 가상 패치(Drop-in Shield 규칙 업데이트)를 동기화한다.

---

### (d) Audit(행위 베이스라인 학습) → Enforce(차단) 전환 메커니즘

무코드 Drop-in 방어막을 운영 환경에 즉시 차단 모드로 투입하면 정상 비즈니스 로직까지 막는 오탐(False Positive) 위험이 있다. 따라서 다음의 **3단계 상태 머신**으로 무중단 전환을 구현한다.

```mermaid
stateDiagram-v2
    [*] --> AUDIT : Drop-in 배치 (SHIELD_MODE=AUDIT)
    AUDIT --> BASELINE_REVIEW : 정상 트래픽 24~72h 수집 (JSONL)
    BASELINE_REVIEW --> ENFORCE : 베이스라인 정책 합성 및 오탐 0건 검증
    ENFORCE --> AUDIT : 긴급 서킷 브레이커 / 정책 롤백 (환경변수 전환)
    ENFORCE --> ENFORCE : 위반 시 SecurityViolationError 즉시 차단 + 감사 로그
```

1. **Phase 1 — `AUDIT` 모드 (관찰 및 학습):**
   - 모든 파일/프로세스/소켓 경계 이벤트를 차단하지 않고 통과시키되, 정책 위반 후보와 정상 호출 패턴을 구조화된 JSONL(`shield_audit.jsonl`)로 기록한다.
   - 허용된 워크스페이스 경로, 필수 실행 바이너리, 필수 외부 API 엔드포인트 목록을 자동 집계하여 **최소 권한 베이스라인 정책(`shield_policy.json`)** 초안을 생성한다.
2. **Phase 2 — `DRY-RUN / SHADOW` 검증:**
   - 합성된 정책을 리플레이하거나 스테이징 트래픽에 적용해 오탐률 0% 및 지연시간 < 1ms SLA를 검증한다.
3. **Phase 3 — `ENFORCE` 모드 (결정론적 Fail-Closed 차단):**
   - 환경변수(`DROPIN_SHIELD_MODE=ENFORCE`) 또는 정책 파일 플래그 전환만으로 즉시 활성화된다.
   - 정책 위반 시 `SecurityViolationError`(또는 `PermissionError` 하위 예외)를 즉시 발생시켜 공격 체인을 중단하고, 감사 로그에 타임스탬프·호출 스택·위반 카테고리·대상 리소스를 기록한다.

---

## 3. 4대 Drop-in 방어 패턴 종합 비교

| 비교 항목 | (a) `sitecustomize.py` 런타임 후킹 | (b) MCP 투명 프록시 래퍼 | (c) CI/CD Patch-Gap 게이트 | (d) Audit → Enforce 전환 엔진 |
| :--- | :--- | :--- | :--- | :--- |
| **적용 계층** | Python 인터프리터 런타임 (In-Process) | 에이전트 ↔ MCP 서버 JSON-RPC 경계 | 빌드·PR·배포 파이프라인 | 전 계층 정책 수명주기 관리 |
| **원본 코드 수정** | 불필요 (폴더 배치 / `PYTHONPATH`) | 불필요 (`mcp.json` 커맨드 래핑) | 불필요 (CI 워크플로우 추가) | 불필요 (환경변수 / 정책 JSON) |
| **런타임 오버헤드** | 매우 낮음 (< 0.1~1.0 ms) | 낮음 (1~5 ms, JSON 파싱/해싱) | 런타임 오버헤드 0 (배포 전 실행) | 모드별 동일 (비동기/경량 로깅) |
| **주 대응 Kill-Chain** | 3·4단계 (파일/셸/외부 전송 차단) | 3단계 (Tool Poisoning · Rug Pull) | 2단계 (패치 Diff 역분석 · 로직 결함) | 전 단계 오탐 제어 및 운영 안정성 |
| **핵심 강점** | 모든 하위 라이브러리(requests 등)를 최하단에서 일괄 통제 | LLM 컨텍스트 오염 원천 차단 및 스키마 무결성 보장 | 제로데이·N-day 무기화 이전에 취약점 노출 창 차단 | 레거시 시스템에 무중단·점진적 보안 도입 가능 |
| **우회 위험 및 보완책** | C 확장/`ctypes` 직접 syscall 우회 → eBPF/컨테이너 네트워크 정책 병행 | 암호화/난독화된 응답 내 간접 인젝션 → 런타임 후킹(a)과 다계층 결합 | 배포 후 런타임 침투 미대응 → (a)(b) 런타임 방어막 필수 병행 | 학습 기간(Audit) 중 이미 침투된 공격 행위 학습 위험 → 민감 경로·임의 셸은 Audit에서도 하드 경고 |

---

## 4. 프로토타입 구현 연계 설계 (`prototype/`)

본 아키텍처의 패턴 (a)와 (d)를 즉시 검증할 수 있도록 `prototype/`에 다음 구성의 경량 프로토타입을 구현한다.

- **`dropin_shield.py`**:
  - `ShieldPolicy` (허용 루트, 차단 경로 패턴, 허용 실행 파일, 허용 네트워크 호스트/CIDR, `AUDIT`/`ENFORCE` 모드)
  - `DropInShield` 컨트롤러 (`install()`, `uninstall()`, 감사 로그 기록, 스레드 안전성, 내부 재귀 호출 방지 가드)
  - 후킹 대상: `builtins.open` / `io.open`, `subprocess.Popen` / `os.system`, `socket.socket.connect` / `socket.socket.connect_ex` / `socket.create_connection`
- **`sitecustomize.py`**:
  - 해당 폴더를 `PYTHONPATH`에 추가하거나 가상환경 `site-packages`에 복사하기만 하면 파이썬 프로세스 기동 시 자동으로 `dropin_shield.activate_from_env()`를 호출하는 무코드 진입점.
- **`test_shield.py`**:
  - 정상 파일 읽기 < 1ms 실측 벤치마크, 민감 파일(`.env`, SSH 키, 경로 탈출) 차단, 비인가 셸 실행 차단, 비인가 외부 IP 연결 차단, `AUDIT` → `ENFORCE` 전환, 그리고 실제 `PYTHONPATH` Drop-in 무코드 삽입 서브프로세스 통합 검증까지 수행하는 `pytest` 스위트.
