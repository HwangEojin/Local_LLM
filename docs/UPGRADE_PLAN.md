# 업그레이드 작업 계획서 (2026-10-30)

**추가 후속 삭제(2026-11-13)**: A1 때 "유지(메타데이터로만)"로 남겨뒀던 `ToolSpec.risk`(read/write/dangerous)
필드 자체를 완전히 제거했다 — `read_only: bool` 하나로 축소. `explore.py` 의 `offered_risks`(dangerous 를
LLM 자율 제안에서 항상 빼던 필터)도 함께 삭제해, 이제 셸 도구(`shell.*`)도 LLM 이 자율적으로 제안할 수
있다(사용자 명시적 결정). 실행 시점의 안전판은 바뀌지 않음 — `config/intercept_rules.json` 의
`ask-dangerous-shell` 규칙이 모든 `shell.*` 호출에 여전히 사람 승인을 강제한다. bootstrap 라운드의
"read 전용만 즉시실행"(CLAUDE.md §1/§7)은 `spec.read_only` 로 그대로 보존됨.

**A1~A3 구현 완료(2026-11-02)**. 실제 구현 시 A1 의 "가정" 표시였던 autonomy 재정의는 **채택하지 않음**으로
확정했다 — 기존 `test_intercept_rules.py`가 "인터셉트 규칙은 자율 모드(full 포함)와 무관하게 항상 사람 승인을
강제한다"를 이미 검증하고 있었고, 그 불변식을 깨는 쪽(autonomy='full'이 인터셉트도 건너뛰게 하는 것)은 운영자가
등록한 통제를 자율 모드로 무력화할 수 있게 만들어 안전성 후퇴라고 판단했다. 결과: `autonomy`는 DB/CLI/UI에
그대로 남지만 `policy.decide()`의 승인 요구 여부에는 더 이상 영향을 주지 않는다(인터셉트 규칙 매치가 유일한
게이트). 상세는 아래 각 항목의 실제 변경 내역 참고.

레퍼런스 프로젝트(레퍼런스 프로젝트) 대비 구조/정책 격차를 메우는 전체 작업 계획. CLAUDE.md §14 절차(조사 → 최소 수정 → 점진적 구현)를 따른다.

관련 논의: 구조 비교(IA/대시보드), 정책 로직 비교(policy.py vs guard.go/intercept.go). 이번 계획서에서 사용자가 확정한 정책 변경 3건을 포함한다.

---

## A. 정책 엔진 변경 (이번에 확정)

### A1. 도구 호출 위험도 체계 삭제

**삭제 대상 (강제/게이팅 로직만)**
- [src/audit/policy.py](../src/audit/policy.py)
  - `Policy.__init__`의 `self.allowed_risks = set(scope["allowed_risks"])`
  - `authorize()`의 `if spec.risk not in self.allowed_risks: raise PolicyDenied(...)`
  - `authorize()`의 `if spec.risk != "read" and not dry_run: approver(...)` 승인 강제 분기 (approver 콜백 자체는 레퍼런스 프로젝트 식 ask로 대체되므로 함께 제거)
- [src/diagnostic_workbench/policy.py](../src/diagnostic_workbench/policy.py) `decide()`
  - `if spec.risk == "read": return ALLOW` 분기 제거
  - `autonomy = ctx.run.get("autonomy", ...)` ~ `ALLOW_WITH_APPROVAL(...위험도...)` 블록 전체 삭제
  - 대체: 스코프/제외/킬스위치 통과 + 인터셉트 규칙 미매치 → **기본 ALLOW** (단, deny 규칙 매치 시 DENY, ask 규칙 매치 시 ALLOW_WITH_APPROVAL — 기존 ask 전용 구조 유지, 3-way 확장은 범위 밖이면 보류)
- [src/audit/schemas.py](../src/audit/schemas.py) `scope_schema`의 `"allowed_risks"` 필수 필드 제거, `tools_schema`의 `"risk": {"enum": [...]}` 요구 제거(또는 선택 필드로 완화)
- [config/scope.json](../config/scope.json) 및 example 파일에서 `allowed_risks` 제거
- [src/webapi/routers/admin.py:103-104](../src/webapi/routers/admin.py) `allowed_risks` 수락/검증 로직 제거
- [src/webapi/routers/admin_extra.py](../src/webapi/routers/admin_extra.py) 도구별 위험도 override API(`risk`, `confirm_lower_risk`, `RISK_ORDER` 비교) 전체 제거 → `disabled` 토글만 남김
- [src/diagnostic_workbench/runs.py:62-89](../src/diagnostic_workbench/runs.py) `RISK_ORDER`, override 병합 시 `risk` 키 제거 → `disabled`만 유지
- `web/src/app/settings/ToolsSection.tsx` 위험도 편집 UI(드롭다운/확인 체크박스) 제거, "사용 안 함" 토글만 남김
- migrations: 스키마 변경 없음(approvals/backlog_items 테이블은 risk를 직접 저장하지 않음) — **DB 마이그레이션 불필요**

**유지 (삭제하지 않음 — 다른 목적으로 쓰이는 read/write 레이블)**
- `ToolSpec.risk` 필드 자체는 존치. 다만 "승인 게이트" 용도가 아니라 **읽기/쓰기 구분 메타데이터**로만 쓰인다:
  - [worker.py:264](../src/diagnostic_workbench/worker.py) 재시도 가능 여부(`spec.risk == "read"`)
  - [worker.py:559,587](../src/diagnostic_workbench/worker.py) 사이드 질문은 읽기 도구만 사용
  - [explore.py:230](../src/diagnostic_workbench/explore.py) bootstrap 1차 탐색이 제안할 수 있는 티어 — `ctx.policy.allowed_risks` 참조를 **하드코딩 `{"read","write"}`** 로 교체(dangerous는 항상 배제, 단 이제는 스코프 승인과 무관하게 고정값)
- `runs.autonomy` 컬럼/필드 유지, 의미 재정의: **"full"일 때 인터셉트 `ask` 매치도 자동 승인**(지금까지 위험도 승인을 건너뛰던 자리를 대신함), "approval"(기본)은 ask 매치 시 그대로 사람 승인 요구. *(가정 — 사용자가 autonomy 토글을 없애라고 하면 쉽게 제거 가능하도록 이 분기 하나로 격리해서 구현)*
- `audit/importer.py`, `audit/schemas.py`의 체크리스트 "위험도(원문)"/`risk-1..5` severity 값은 **완전히 별개 개념**(원본 가이드의 finding 심각도) — 건드리지 않음

### A2. 실패 귀속(Observer/G5) 패턴 적용 — 레퍼런스 프로젝트 구조 반영

레퍼런스: [레퍼런스 프로젝트 guard.go `postToolUse`](레퍼런스 프로젝트 참고, `guard/guard.go:154-183`) — Bash 결과를 정규식(`403|forbidden|waf|blocked|rate.?limit|429|captcha|denied`)으로 `blocked|error|ok` 분류해 누적.

적용 위치: [src/diagnostic_workbench/worker.py](../src/diagnostic_workbench/worker.py) 도구 실행 결과 처리부(현재 성공/실패만 구분하는 지점).
- 도구 실행 후 출력(stdout/HTTP 응답 본문 등)에 정규식 매칭 → `ok | blocked | error` 분류를 작업 결과 메타데이터에 기록 (새 컬럼 불필요하면 `backlog_items`/`tool_calls` 기존 JSON 메타 컬럼에 저장 — 스키마 조사 후 결정)
- Planner([planner.py](../src/diagnostic_workbench/planner.py))가 동일 작업이 `blocked`로 연속 실패하면 "동일 실패 무한반복 금지"(CLAUDE.md §6) 규칙과 연동해 대체 전략(다른 도구/다른 인자)을 제안하도록 후속작업 생성 로직에 신호 전달
- 분류 패턴은 한국어 사이트 대응을 위해 `차단됨|거부됨|limit` 등 한글 키워드도 추가 검토
- 감사 로그에 분류 결과 기록(CLAUDE.md §8 감사로그 요구사항과 연결)

### A3. 차단 프레이밍 적용 — 레퍼런스 프로젝트 구조 반영

레퍼런스: [레퍼런스 프로젝트 guard.go `systemBlockMessage`](레퍼런스 프로젝트 참고, `guard/guard.go:135-150`) — "이 차단은 플랫폼 통제이며 대상의 방어가 아니다"를 명시해 에이전트가 우회를 시도하지 않게 유도.

적용 위치: [src/diagnostic_workbench/policy.py](../src/diagnostic_workbench/policy.py) `Decision`이 `DENY`/`ALLOW_WITH_APPROVAL`(미승인 상태)로 LLM에 되돌아가는 지점, 그리고 worker.py가 그 reason을 LLM 프롬프트/후속 계획 입력에 넣는 지점.
- 새 헬퍼 `frame_block_message(reason: str) -> str` 추가 (예: `"[워크벤치 정책 통제 — 대상 방어 아님] {reason}. 이 작업은 허용되지 않음. 다른 방법으로 우회하지 말고 다른 가설/도구를 시도할 것."`)
- **원본 reason은 그대로 감사 로그/DB에 남기고**, 프레이밍 문구는 LLM에게 보내는 메시지에만 씌운다 (레퍼런스 프로젝트도 `g.record`에는 raw reason, `hook.Result.Message`에만 프레이밍 — 동일 원칙 유지)
- 적용 지점: `policy.decide()`가 반환하는 `Decision.reason`을 LLM 쪽 입력으로 쓰는 모든 경로(explore.py 부트스트랩 제안 거부 피드백, worker.py 실행 거부 피드백)에서 `frame_block_message()`를 통과시켜 전달

---

## B. 프론트/IA 업그레이드 (이전 계획 유지)

1. **사이드바 재편 — 구현 완료(2026-11-02)**: `Header.tsx` 상단 탭 → 좌측 사이드바(`src/components/Sidebar.tsx`), `(main)` 라우트 그룹(`src/app/(main)/`, URL 불변) 도입, "작업"(대시보드/실행/명령이력) · "시스템"(설정/감사로그) 2분할. `AuthGate`/`KillSwitchBanner` 도 레이아웃으로 올려 각 page.tsx 중복 제거. **자산/발견사항/트래픽·증거는 B2(작업 화면 분리)에서 독립 페이지가 생길 때, LLM/MCP/에이전트/인터셉트/알림/스킬/도구는 B4(라우터 재편)에서 설정 내부 섹션이 독립 URL을 받을 때 사이드바에 추가** — 지금은 실제로 존재하는 라우트만 링크한다. `Header.tsx`는 삭제, 사용처 없음 확인(grep). 브라우저로 7개 라우트(대시보드/실행/실행 상세/새 진단/명령이력/감사로그/설정) 전부 직접 접속해 사이드바·active 상태·콘솔 에러 없음 확인.
2. **작업 화면 분리 — 구현 완료(2026-11-02)**: `GET /api/findings`/`GET /api/traffic`(신규 `src/webapi/routers/global_views.py`, findings/evidence 를 runs 와 조인해 조회만 함, 새 진단 로직 없음) + 프론트 `/findings`·`/traffic` 페이지(사이드바 "작업" 그룹에 추가). 상세·검토·재검증 쓰기 동작은 각 행의 `run_id`로 기존 run-scope 엔드포인트(`FindingPanel`)를 그대로 재사용 — 새 쓰기 경로 없음. `runs/[id]`의 기존 탭은 그대로 둠(실행 범위로 보고 싶을 때 여전히 유용). 백엔드 테스트 3건 추가, 브라우저로 두 페이지 모두 실데이터 렌더링·상세 패널 열림 확인.
3. **대시보드 강화 — 구현 완료(2026-11-02)**: 기존 `model_calls` 테이블(이미 explore.py 가 호출마다 기록)을 `/api/dashboard`에서 집계(`token_daily`/`token_totals`)해 막대 차트로, `/api/admin/audit`를 재사용해 최근 활동 피드, `/api/findings?status=NEEDS_REVIEW`(B2)를 재사용해 검토 대기 패널 추가. 새 테이블·새 쓰기 경로 없음. 백엔드 테스트 1건 추가, 브라우저로 실데이터(토큰 18,186/27건, 활동 8건) 렌더링 확인.
4. **백엔드 라우터 재편 — 구현 완료(2026-11-02)**: `admin.py`/`admin_extra.py`를 `admin_agents.py`/`admin_mcp.py`(기존 파일에 토글 엔드포인트 합침)/`admin_notify.py`/`admin_skills.py`/`admin_tools.py`/`admin_intercept.py`로 분리(프론트 설정 탭과 1:1). `admin.py`에는 scope/workbench/settings/kill-switch/checklists/audit/approvals(5개 카테고리에 안 들어가는 공통 시스템 설정)만 남음. 엔드포인트 URL·동작은 전부 그대로(새 로직 없음) — 전체 테스트 244 passed로 무회귀 확인, 브라우저로 6개 설정 탭(에이전트/도구/MCP/인터셉트/알림/스킬) 전부 재확인.
5. **디자인 톤 — 구현 완료(2026-11-02)**: 다크테마는 유지. 레퍼런스 프로젝트 참고해 목록 테이블(실행/발견 사항/트래픽/감사 로그) 셀 패딩을 `px-4 py-2` → `px-3 py-1.5`로 좁혀 한 화면에 더 많은 행이 보이게 함. `runs/[id]` 상세 페이지는 테이블과 카드가 같은 패딩 클래스를 섞어 써서 범위에서 제외(건드리면 카드 레이아웃까지 바뀜 — 더 다듬으려면 상세 페이지를 테이블/카드용 클래스로 먼저 분리해야 함).

---

## C. 작업 순서 (권장)

| 순서 | 작업 | 이유 |
|---|---|---|
| 1 | A1 위험도 체계 삭제 (백엔드 전용, UI 변경 최소) | 다른 모든 정책 변경의 전제 — 먼저 안정화해야 A2/A3가 깨끗하게 올라감 |
| 2 | 관련 테스트 수정/추가: `test_tools_kill_switch.py`, `test_autonomy_binary.py`, 신규 `test_policy_no_risk_gate.py` | 회귀 방지 |
| 3 | A2 실패 귀속 패턴 | Worker 실행 흐름에 비파괴적으로 추가 가능 |
| 4 | A3 차단 프레이밍 | A1 정리 후 reason 문자열 흐름이 명확해진 상태에서 적용 |
| 5 | B1~B2 (사이드바, 작업화면 분리) | 정책 변경과 독립적, 병행 가능 |
| 6 | B3~B5 (대시보드/라우터/디자인) | 마지막 — 상대적으로 저위험 |

A군(정책)과 B군(IA)은 서로 의존성이 없어 **병렬 진행 가능**.

## D. 리스크 / 확인 필요 — 전부 해소됨(2026-11-02)

- **위험도 게이트 삭제의 실질 효과 — 해결**: 점검 결과 `config/intercept_rules.json`(공유, Git 추적)이 비어 있었다(예시 파일만 있고 실제 파일은 없었음) — write/dangerous 도구 39개가 전부 승인 없이 바로 실행되는 상태였다. 등록된 레지스트리를 전수 조사해 write/dangerous 도구를 전부 커버하는 규칙 7개를 추가(`config/intercept_rules.json`), 회귀 테스트(`test_intercept_rules_cover_nonread_tools.py`)로 "새 write/dangerous 도구가 등록됐는데 규칙이 없으면" 테스트가 실패하도록 고정.
- `runs.autonomy` 의미 재정의 — **채택 안 함으로 확정**(위 상단 메모 참고).
- A2 실패 귀속 저장 위치 — **해결**: `tool_invocations.outcome_class` 신규 컬럼(마이그레이션 0019)으로 결정, 구현 완료.
- **Planner 자동 전략 전환 — 추가 구현(2026-11-02)**: PAST_FAILURES로 LLM에 신호만 주는 것만으로는 프롬프트를 무시하고 같은 조합을 또 제안할 수 있어, `worker.blocked_streak()`(같은 실행·자산·도구 조합의 최근 연속 blocked 횟수)를 추가하고 `explore.propose()`의 제안 승인 체인에 연결 — 연속 2회 이상 차단된 조합은 Python이 직접 거부(기존 REJECTED 탐색 노드 기록 경로 재사용, 새 로직 최소화). 테스트 4건 추가(`test_blocked_streak.py`).

## E. MCP/스킬 레퍼런스 프로젝트 동일 적용 + 미확인 모듈 재조사(2026-11-02)

재점검(별도 fork 조사)으로 레퍼런스 프로젝트 `web/src/app/(main)/system/mcp/`·`system/skills/`의 실제 레이아웃·로직과, 이전에 "미확인"으로 남겼던 `llmpool/`·`llmrec/`·`selfupdate/`·`mcphttp/`를 확인했다.

- **MCP stdio 지원 — 레퍼런스 프로젝트와 동일하게 적용(사용자 확정)**: 레퍼런스 프로젝트의 stdio(웹에서 받은 command를 이 PC에서 실행) 로직은 애초 CLAUDE.md §8과 충돌한다고 보고했으나, 사용자가 "그대로 옮기기"를 선택해 적용했다. `admin_mcp.py`에 `transport=stdio` 지원 추가, 단 **레퍼런스 프로젝트엔 없는 안전장치**로 `confirm_stdio` 별도 확인을 항상 요구하고 env는 raw 값이 아니라 호스트 환경변수 이름(`env_from`)으로만 받는다. 등록 이후의 실제 도구 '호출'은 stdio든 sse든 기존과 동일하게 `policy.decide()`를 통과한다 — 이번 변경은 '누가 서버를 등록할 수 있는지'만 바꿨다. 프론트(`McpAddCard.tsx`)에 전송 방식 선택 UI 추가. 테스트 2건 추가.
- **스킬 ZIP 업로드 — 레퍼런스 프로젝트와 동일하게 적용**: `admin_skills.py`에 `POST /api/admin/skills/import-zip` 추가. ZIP 안에서 **SKILL.md 하나만** 읽고 scripts/ 등 다른 파일은 열어보지도 않는다(우리 스킬은 LLM 프롬프트 지침일 뿐 실행 대상이 아니므로 애초에 실행 경로가 없음 — 이 설계는 유지). 프론트(`SkillsSection.tsx`)에 파일 업로드 입력 추가. 테스트 1건(scripts/run.sh가 무시되는지 포함) 추가.
- **화면 디자인 — 레이아웃만 참고, 색상은 다크 유지(사용자 확정)**: 레퍼런스 프로젝트는 카드그리드+Sheet 드로어(MCP), 파일트리+상세(스킬)에 라이트 테마다. 이번엔 기능(stdio, ZIP)만 이식하고 전체 레이아웃 재구성은 하지 않았다 — 시간·비용 대비 가치가 낮다고 판단해 범위에서 뺌(필요하면 별도 작업).
- **`llmpool/`(클라우드 LLM 장애조치 체인)** — 미채택. 기존 세션 판단("크레딧 소진 대응용이라 제외")이 코드로 재확인됨, 로컬 Ollama 중심 구조라 불필요.
- **`llmrec/`(LLM 호출 원문 기록) — 채택, 구현 완료**: `model_calls.request_text`/`response_text`(마이그레이션 0020) 추가, 저장 전 `mask_secrets`로 마스킹(explore.py의 `_ModelLog.record_model_call`, `audit/local_model.py`, `audit/claude_cli_model.py` 세 곳 모두 연결). `GET /api/llm-records` + `/llm-records` 전역 페이지(사이드바 "작업" 그룹에 추가). 이전 조사에서 찾은 "LLM 호출 기록 전역 화면 없음" 갭을 메움. 테스트 1건 추가.
- **`selfupdate/`(바이너리 자가 업데이트)** — 미채택. Python 소스 체크아웃 배포라 전제 자체가 안 맞음.
- **`mcphttp/`(SSE/HTTP MCP 전송 자체 구현)** — 미채택, 이미 더 나은 대안 보유. 우리는 공식 Python MCP SDK(`audit/mcp_client.py`)가 stdio+sse 전송을 이미 지원.

---

## F. 에이전트/MCP/스킬 — 레퍼런스 프로젝트와 "코드~UI 완전 동일" 계획(2026-11-02 작성, 하위 항목(F1~F5) 전부 구현 완료)

사용자가 세 화면을 코드 레벨부터 웹 UI 디자인까지 완벽하게 똑같이 만들라고 요청. MCP·스킬은 핵심 로직(stdio, ZIP)을 이미 이식했으므로(§E) 여기선 **남은 것**(UI 레이아웃 재현)과 **에이전트**(이번에 처음 조사)를 다룬다. 에이전트 쪽은 안전한 추가 기능과 CLAUDE.md 구조와 충돌하는 기능이 섞여 있어 구분해서 적는다.

### F1. MCP 화면 — 레이아웃을 레퍼런스 프로젝트와 동일하게(기능은 이미 동일)

현재: `settings` 페이지 안에 `McpAddCard.tsx`(등록 폼) + 목록(세로 나열 리스트). 레퍼런스 프로젝트: 카드 그리드(`grid-cols-1 sm:2 lg:4`, 맨 앞 점선 "+추가" 카드) → 카드 클릭 시 우측 Sheet 드로어, 드로어 안 Tabs("설정"/"도구(N)").

구현 단계:
1. `web/src/components/ui.tsx`에 `Sheet`(우측 드로어, `ConfirmDialog`와 같은 포지셔닝 패턴 재사용) 컴포넌트 추가 — 없으면 새로 작성, 다크테마 토큰 사용.
2. `settings` MCP 섹션을 카드 그리드로 교체: 각 카드 = 아이콘+이름+transport 뱃지+Switch(켜기/끄기)+삭제, 하단에 도구 개수.
3. 카드 클릭 → Sheet 열기, 탭 2개("설정": 현재 `McpAddCard.tsx` 폼을 편집 모드로 재사용, "도구": 등록된 도구 이름+위험도+scope_args 읽기전용 표로 보여줌 — 새 백엔드 불필요, `GET /api/admin/tools`로 이미 조회 가능).
4. "에이전트별 가시성" 체크박스(레퍼런스 프로젝트 고유 멀티에이전트 개념)는 F3 에이전트 자유생성이 구현될 때만 의미가 생김 — 그 전까지는 이식 보류.

새 백엔드 불필요(API는 §E에서 이미 stdio까지 맞춤). 프론트 전용 작업.

### F2. 스킬 화면 — 레이아웃을 레퍼런스 프로젝트와 동일하게(기능은 이미 동일)

현재: `settings` 페이지 안에 `SkillsSection.tsx`(가져오기 폼 + 세로 카드 목록). 레퍼런스 프로젝트: 좌측 264px 파일트리 + 우측 상세/편집 패널, 상단 "누락된 스킬" 배지.

구현 단계:
1. 좌측 트리: 스킬 이름 목록(우리는 단일 파일 개념이라 레퍼런스 프로젝트의 다중 파일 트리와 달리 평평한 목록이면 충분 — "파일트리처럼 보이는 단일 목록"으로 레이아웃만 맞춤).
2. 우측 패널: 현재 `SkillEditor`를 그대로 옮기되 레이아웃만 2단 분할로 변경.
3. "누락된 스킬" 배지: 우리 스킬은 역할에 자동 첨부되는 구조라(이름으로 호출 안 함) 레퍼런스 프로젝트의 "호출됐는데 없음" 개념 자체가 성립 안 함 — **이식 안 함**(기능이 없는 게 아니라 개념이 안 맞음, §E에서 이미 결론).

새 백엔드 불필요. 프론트 전용 작업.

### F3. 에이전트 화면 — 가장 큼, 안전/위험 기능 분리 필요

**우리 현재**: `admin_agents.py`(역할별 프롬프트 GET/PUT/reset) + `AgentsSection.tsx`(역할 5개 고정: planner/worker/analyst/goals/reporter, 프롬프트 텍스트영역만). 모델 지정은 `/runs/new`에 따로 있음.

**레퍼런스 프로젝트**: 카드 그리드로 에이전트 **무제한 생성**(builtin+custom), 카드 클릭 시 Sheet 드로어에 탭 6개 — 설정+프롬프트(LLM 프로파일·max_turns·run_seconds·web_search·**interactive_shell** 토글, 프롬프트 버전관리+diff), wrapup 프롬프트, MCP 가시성, Skill 가시성, Tool 바인딩, **Triggers**(interval/on_finding/on_goal_met/on_task_timeout/on_tool_call/on_task_create 조건으로 **운영자 개입 없이 새 작업을 자동 기동**).

#### F3a. 충돌 없음 — 그대로 구현 가능

| 기능 | 구현 위치 | 비고 |
|---|---|---|
| LLM 프로파일 개별 바인딩 | `admin_agents.py`에 `llm_profile` 필드 추가, `agent_prompts` 테이블에 컬럼 추가(새 마이그레이션) | 이미 `/runs/new`에 같은 개념(역할별 모델) 있음 — 재사용/통합 검토 |
| 프롬프트 버전관리 + diff | 새 테이블(`agent_prompt_versions`, 기존 `agent_prompts` 갱신 시 이전 값 보존) | `finding_review_history`와 같은 append-only 이력 패턴 재사용 |
| ~~max_turns / run_seconds~~ | **구현 안 함(재검토 결과)** — 레퍼런스 프로젝트는 멀티턴 에이전트 루프가 있어 "턴 수"가 의미 있지만, 이 프로젝트의 worker.py 는 백로그 작업 1건당 LLM 호출 1번(도구 1개 선택)으로 끝나 "턴"이라는 단위가 아예 없다. 유사한 것을 새로 만들면 CLAUDE.md §5/§8-10 "작업수·실행시간 하드리밋은 체크리스트 작업에만 적용, 자율 탐색은 하드리밋 없음"과 충돌한다(이미 있는 max_tasks/max_explorations/budget.timeout_s 가 바로 그 체크리스트 전용 한도). 호출 1건의 타임아웃은 이미 llm_profiles.json 의 profile별 `timeout_s`로 있고 F3a-2(역할별 기본 프로파일)로 역할마다 그 프로파일을 고를 수 있게 됐으니 추가 컬럼 없이 커버됨 |
| web_search 토글 | 현재 web_search 기능 자체가 없음 — 토글 UI만으로는 의미 없음, **토글이 실제로 켜는 기능이 있어야 함**(범위 밖, 별도 과제) |
| ~~Skill 가시성 바인딩~~ | **이미 있음(재확인)** — `agent_skills.roles`(마이그레이션 0017)와 SkillsSection.tsx 의 역할 체크박스로 F2 이전부터 구현돼 있었다. 새로 만들 필요 없음 |
| ~~MCP/Tool 가시성 바인딩~~ | **구현함**(사용자가 보류 권고에도 진행 요청) — `config/tools.local.json`에 `hidden_from: {tool_name: [role,...]}` 추가(스키마: `audit/schemas.py` TOOL_OVERRIDES), `prompts.visible_tools()`가 그 역할의 제안 후보만 걸러내고, `explore.py::_context`(planner)·`worker.py`의 worker-decide(worker) 두 지점에만 적용. `registry()`(실행 경로, policy.decide() 가 보는 전체 목록)는 전혀 안 건드림 — 숨겨도 다른 경로로 호출되면 그대로 판정됨. 도구 설정 화면에 역할별(planner/worker) 체크박스로 노출. MCP 서버는 도구 단위로 이미 이 목록에 개별 항목으로 들어 있어 서버 전체용 별도 토글은 안 만듦(중복) |
| ~~에이전트 "생성"(제한적)~~ | **구현함(2026-11-10)** — 5개 고정 역할은 그대로 두고, 새 테이블 `agent_profiles`(role, name, prompt_overrides jsonb, llm_profile)로 역할마다 이름 있는 프로파일을 여러 개 둘 수 있게 했다. `prompts.get()` 이 `profile_name` 을 받으면 전역 `agent_prompts` 오버라이드보다 먼저 그 프로파일의 재정의를 본다(없으면 전역값, 그것도 없으면 기본값 — 순수 추가 기능). `runs.create_run` 은 `agent_profile_names`(역할→프로파일 이름)를 검증하고, 프로파일의 `llm_profile` 을 명시적 `agent_models` 지정이 없는 역할의 기본값으로만 채운다(명시적 지정이 우선). 설정 화면(에이전트 탭, 역할별 "이름 있는 프로파일" 섹션)에서 만들기/삭제, `/runs/new` 화면에서 역할별 드롭다운으로 선택. 레퍼런스 프로젝트처럼 완전 자유 역할 생성은 여전히 안 함(CLAUDE.md §6 재설계가 필요해서) — 그 절충안 그대로 구현 |

#### F3b. 충돌 있음 — 설계 결정 (2026-11-10 완료, 사용자가 둘 다 "확장 설계부터" 선택)

##### F3b-1. Triggers — 확장 설계(기존 `enrich.py` 패턴을 그대로 재사용) — **구현 완료(2026-11-10)**

핵심 발견: `enrich.py`(자산 보강)가 이미 "LLM 판단 없이 planner 가 매 계획 주기에 스스로 조건을 보고 작업을
큐에 올리는" 바로 그 패턴이다(`enrich.enqueue(ctx)` → `exploration_nodes(origin='enrich')` + `backlog_items
(kind='exploration')` 삽입 → `planner._admit()` 가 다음 줄에서 모든 PENDING 항목에 `policy.decide()` 를
돌려 READY/BLOCKED 를 가린다). Triggers 는 이 패턴을 조건 종류만 늘려 그대로 쓰면 되고, **새 실행 경로나
새 스케줄러를 만들 필요가 없다** — `planner.plan()` 바깥에서 독립적으로 도는 코드가 전혀 없으므로
CLAUDE.md §5/§8 이 요구하는 "예산·Kill Switch 가 그 루프 안을 전제"하는 조건이 설계만으로 자동 만족된다:

- `planner.plan()` 은 오직 `coordinator.run_loop()`(매 반복에서 먼저 `stop_file`/`deadline`/`CANCELLED` 확인)
  또는 `_wait_for_wake()`(하트비트/디바운스 전에 먼저 `_stop_reason()` 확인) 안에서만 호출된다 — 그 바깥에서
  트리거를 평가하는 별도 프로세스를 만들지 않는 한 Kill Switch·시간예산을 벗어날 길이 없다.
- 설사 그 틈에 트리거가 작업을 큐에 넣었더라도 `policy.decide()` 자체가 `cfg.stop_file.exists()` 를
  독립적으로 다시 확인하므로(policy.py:75) 이중으로 막힌다.

**새 테이블** `run_triggers`(마이그레이션 예정, 아직 미적용):
```sql
CREATE TABLE run_triggers (
    id              bigserial PRIMARY KEY,
    run_id          uuid NOT NULL REFERENCES runs(id),
    name            text NOT NULL,
    condition_kind  text NOT NULL CHECK (condition_kind IN
                     ('interval','on_finding','on_goal_met','on_task_timeout','on_tool_call','on_task_create')),
    condition_args  jsonb NOT NULL DEFAULT '{}',
    tool            text NOT NULL,
    args            jsonb NOT NULL DEFAULT '{}',
    target_asset_id uuid REFERENCES assets(id),
    enabled         boolean NOT NULL DEFAULT true,
    last_checked_at timestamptz NOT NULL DEFAULT now(),  -- 조건별 "마지막으로 본 시점" 커서(중복 발화 방지)
    created_by      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
```

**새 모듈** `triggers.py`(`enrich.py` 와 같은 모양):
```python
def evaluate(ctx) -> int:
    """활성 트리거를 조건별로 확인해 작업을 큐에 올린다. LLM 을 부르지 않는다(결정론적 규칙)."""
    conn, run_id = ctx.conn, ctx.run["id"]
    accepted = 0
    for t in conn.execute("SELECT * FROM run_triggers WHERE run_id=%s AND enabled", (run_id,)).fetchall():
        fired_key = _check(ctx, t)   # 조건 종류별 분기. 발동했으면 고유 컨텍스트 문자열(예: finding id), 아니면 None
        conn.execute("UPDATE run_triggers SET last_checked_at=now() WHERE id=%s", (t["id"],))
        if fired_key is None:
            continue
        key = f"trigger:{t['id']}:{fired_key}"
        if conn.execute("SELECT 1 FROM backlog_items WHERE run_id=%s AND idempotency_key=%s",
                        (run_id, key)).fetchone():
            continue
        node = conn.execute(
            "INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','trigger',%s) "
            "RETURNING id", (run_id, Jsonb({"trigger_id": t["id"], "tool": t["tool"], "args": t["args"]}))
        ).fetchone()["id"]
        conn.execute("INSERT INTO exploration_anchors (node_id, asset_id) VALUES (%s,%s)", (node, t["target_asset_id"]))
        conn.execute(
            "INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, idempotency_key, "
            "reason, payload, max_attempts) VALUES (%s,'exploration',%s,%s,70,%s,%s,%s,1) "
            "ON CONFLICT (run_id, idempotency_key) DO NOTHING",
            (run_id, node, t["target_asset_id"], key, f"트리거 '{t['name']}' 발동",
             Jsonb({"tool": t["tool"], "args": t["args"]})))
        accepted += 1
    return accepted
```
`_check(ctx, t)` 조건별 분기(전부 `t["last_checked_at"]` 이후의 새 행만 봄 — 이미 처리한 과거 이벤트가 다시
발동하지 않게):
- `interval`: `now() - t["last_checked_at"] >= condition_args.seconds` 면 발동(fired_key = 그 시각의 분 단위 문자열).
- `on_finding`: `findings WHERE run_id=... AND created_at > last_checked_at` 에 새 행이 있으면 그 `id` 로 발동.
- `on_task_timeout`: `backlog.reclaim_expired()` 가 이미 추적하는 lease 만료 항목 중 `last_checked_at` 이후 것.
- `on_tool_call`: Worker Activity(`traces`)에서 `tool = condition_args.tool` 인 새 호출.
- `on_task_create` / `on_goal_met`: 각각 `backlog_items`/목표-체크리스트 달성 여부를 같은 방식으로 커서 비교.

`planner.plan()` 에 딱 한 줄 추가: `enrich.enqueue(ctx)` 바로 옆에 `"triggered": triggers.evaluate(ctx) if
ctx.cfg.triggers_enabled else 0,`. 체크리스트 작업(`max_tasks`)과 달리 트리거 작업은 탐색(exploration)과
같은 취급 — **하드리밋을 걸지 않음**(CLAUDE.md §5 "자율 탐색은 하드리밋 없음"과 일관). 대신 UI에서 `interval`
최소값(예: 30초)을 강제해 폭주를 막는 소프트 가드만 둔다.

##### F3b-2. interactive_shell — 확장 설계(새 정책 코드 불필요, 기존 게이트에 올리기만 하면 됨) — **구현 완료(2026-11-10)**

핵심 발견: `explore.py::_context()` 의 `offered_risks = {"read", "write"}` 가 이미 `dangerous` 위험도 도구를
LLM 자율 제안에서 항상 제외한다("dangerous 는 항상 뺀다" 주석, explore.py:234). 즉 셸 도구를 `risk="dangerous"`
로 등록만 하면 **Planner/LLM 은 애초에 셸을 자율적으로 열거나 쓸 수 없고**, 운영자가 `collect`(cli)/webapi
의 명시적 단일 호출 경로로만 쓸 수 있다 — 그 경로는 이미 `--approve-as`(읽기 전용이 아닌 도구 승인자 지정)를
요구한다. CLAUDE.md §8-7 "LLM 출력 문자열을 검증 없이 셸로 실행하지 않음"을 지키기 위해 **새 정책 코드를
만들 필요가 없다** — 기존 위험도 분류·collect 승인 경로에 얹기만 하면 된다. 새 실행 경로(소켓을 직접 열어
LLM 출력을 바로 셸에 쓰는 것)를 만들지 않는 것이 유일한 규칙이다.

설계:
1. `tools.py` 에 `shell.open_session`/`shell.send`/`shell.close_session` 세 개를 보통 `ToolSpec`으로 등록
   (`risk="dangerous"`, `scope_args={"host": "host"}` 등 대상과 묶음). `shell.send` 의 `args_schema` 는
   `{"session_id": str, "command": str}` — **명령 문자열도 다른 도구 인자와 똑같이 `ctx.policy.authorize()`/
   인터셉트 규칙을 거친다**: "이 세션에 뭘 써도 되는가"가 아니라 "이 명령 하나"가 매번 독립적으로 판정받는다.
2. 세션 상태(PTY 핸들)는 작은 테이블 `shell_sessions(id, run_id, asset_id, pid, opened_at, closed_at)` +
   같은 Worker 프로세스 안의 레지스트리(dict)로 보관. Worker 프로세스가 재시작되면 세션도 끝남 — 레퍼런스 프로젝트 수준의
   "완전한 영속"은 아니지만, 그 이상(별도 장수 프로세스 관리자)은 이번 단계에서 과하다고 판단해 범위 밖으로 둠.
3. 운영자에게 권장: `shell\.` 패턴의 인터셉트 규칙을 기본으로 추가해 `collect` 호출자 자신 말고 **다른 사람의
   승인**을 강제(선택적 강화 — CLAUDE.md 가 요구하진 않지만 레퍼런스 프로젝트 Go 서버의 실제 검사 여부가 미확인인 채로
   남아 있으니 우리 쪽은 한 겹 더 두는 쪽을 권장).

**구현 완료(2026-11-10)**: 마이그레이션 0023(`run_triggers`)+0024(target_asset_id NOT NULL), `triggers.py`
(조건 6종), `planner.plan()` 연결, `tools.py` 의 `shell.open_session`/`send`/`close_session`(risk="dangerous",
파이프 기반, Kill Switch 반장 스레드), 런 상세 화면의 "트리거" 탭(만들기/켜기·끄기/삭제). `shell_sessions`
테이블은 안 만들었다(F3b-2 설계대로 — 열기/명령/닫기 각 호출이 기존 tool_invocations/evidence 에 그대로
남아 새 테이블이 필요 없었음). 테스트: `test_triggers.py`(7), `test_triggers_api.py`(6), `test_shell_tools.py`
(6) — 실제 planner.plan() 한 사이클로 트리거가 backlog_items(READY)까지 가는 것과 셸 도구가 LLM 자율
제안 프롬프트에 전혀 안 나타나는 것(explore._context 출력 직접 확인)을 끝까지 확인함.

### F5. 커스텀 에이전트(레퍼런스 프로젝트 자유 에이전트 생성, 2026-11-13) — 구현 완료

F3에서 "완전 자유 역할 생성은 CLAUDE.md §6 재설계가 필요해서" 보류했던 부분을 다른 설계로 메웠다. 5개
고정 역할(자율 탐색 루프 자체)은 그대로 두고, Triggers(F3b-1)를 확장해 "운영자가 이름·프롬프트·모델·
허용 도구를 자유롭게 정의하고 무제한 만들고 지울 수 있는 에이전트"를 그 위에 얹었다 — 트리거가 발동할
때 고정 tool/args 대신 그 에이전트의 LLM 이 자기 허용 도구 안에서 직접 고른다. 고른 뒤의 실행 경로는
완전히 같다(backlog_items → policy.decide()).

새 테이블 `custom_agents`(0026), `run_triggers.custom_agent_id`(0027). `triggers.py::_agent_decide()`가
LLM 실패/허용 밖 응답이면 그 발동만 건너뛴다(새 정책 코드 없음). `explore.make_llm_for_spec()`를
`make_llm()` 옆에 독립적으로 추가(기존 5역할 경로 무변경). 웹: 설정→에이전트 화면에 카드그리드+Sheet로
생성/수정/삭제(참조 중인 트리거가 있으면 409로 삭제 차단), 트리거 만들기 폼에 "고정 도구/커스텀 에이전트"
라디오. 테스트: `test_custom_agents_api.py`(7), `test_triggers.py`+4, `test_triggers_api.py`+3 — 전체
308건 통과(기존 무관 실패 1건 제외). 브라우저로 생성→트리거 연결→표시까지 끝까지 확인.

### F4. 권장 순서 — 전부 완료

1. F1(MCP 레이아웃), F2(스킬 레이아웃) — 완료
2. F3a(에이전트 안전 기능: 프롬프트 버전이력, 역할별 기본 모델, 도구/MCP 역할별 가시성, 이름 있는 프로파일) — 완료
3. F3b(Triggers, interactive_shell) — 설계 + 구현 완료(위 F3b-1/F3b-2)
4. F1c(에이전트 레이아웃, 2026-11-10) — **완료**. 레퍼런스 프로젝트 `web/src/app/(main)/system/agents/page.tsx` +
   `agent-editor.tsx` 조사 결과: 카드 그리드(에이전트 목록) + 클릭 시 Sheet 드로어(탭 6개: prompt/wrapup/
   mcp/skill/tools/triggers) 구조. F1(MCP)·F2(스킬) 때 이미 쓴 "카드그리드+Sheet" 패턴을 `AgentsSection.tsx`
   에도 그대로 적용 — 역할 5개를 카드로, 클릭하면 Sheet 안에 탭 3개(프롬프트/프로파일/가시성). 레퍼런스 프로젝트와 다른
   점(의도적):
   - 역할 "카드"가 레퍼런스 프로젝트처럼 무제한 생성되는 에이전트가 아니라 고정 5역할 그대로(F3a 때 이미 확정한 "이름
     있는 프로파일" 절충안과 일관) — 그래서 각 카드에 "삭제" 버튼이 없음(고정 역할이라 지울 수 없음).
   - wrapup 탭 없음 — 그 개념(응답 후 마무리 프롬프트) 자체가 이 프로젝트 구조에 없음(worker.py 가 작업당
     호출 1번으로 끝남, F3a 때 max_turns/run_seconds 안 만든 것과 같은 이유).
   - Triggers 탭 없음 — 우리 트리거는 role 이 아니라 run 단위(`run_triggers.run_id`)라 "이 역할의 트리거"
     라는 개념 자체가 없음(F3b-1 설계: 트리거는 진단 실행 화면의 "트리거" 탭에서 관리).
   - MCP/Skill/Tools 세 탭을 "가시성" 한 탭으로 합침 — 우리는 opt-in 허용목록이 아니라 opt-out
     숨기기(hidden_from)/스킬은 이미 role 배열 방식이라, 체크박스 두 목록(스킬/도구)이면 충분해서 탭을
     나눌 필요가 없었음. 새 백엔드 코드 없음 — 기존 `/api/admin/skills`·`/api/admin/tools` PUT 을 그대로
     재사용(다른 화면의 편집 로직과 중복 없음, 같은 API를 다른 화면에서도 부르는 것뿐).

---

## G. 발견 사항 품질·검토·이력 업그레이드 (2026-11-13 작성, 결정 D1~D7 확정, G8 작업표 전부 구현 완료)

외부 제안서(GPT 작성 "Local LLM Security Workbench" 개선안)를 커밋 `fbc353c` 기준 실제 코드와 대조해
**이미 있는 것 / 원칙과 충돌하는 것 / 진짜 공백**으로 나눈 뒤, 진짜 공백만 작업 단위로 옮긴 계획이다.
CLAUDE.md §14 절차(조사 → 비교 → 최소 수정 계획 → 점진적 구현)를 따르며, 아래 "조사 결과"는 실제로 코드를
열어 확인한 것만 적었다.

### G0. 제안서 대조 결과 (구현 대상 선정 근거)

**이미 구현됨 — 다시 만들지 않음**

| 제안 | 실제 위치 |
|---|---|
| 승인 만료 | `approvals.expires_at`(0001), `policy.py:107` 이 미만료 승인만 인정 |
| Kill Switch UI | `admin.py` `/kill-switch/engage·release`, `data/STOP` |
| Worker 장애 복구 | `lease_s` 만료 → READY, 시도 초과 → FAILED (`backlog.reclaim_expired`) |
| 작업 재개 / 재시도 / 승인 | `run start`(PAUSED·COMPLETED 재개), `backlog/{id}/retry`, `retry-all`, `approve` |
| 반복 실패 방지 | `worker.blocked_streak()` + Planner 전략 전환(§D) |
| 보고서 승인 | `POST /runs/{run}/report/{filename}/approve` |
| 내보내기 | `GET /runs/{run}/findings/export`, `GET /api/admin/audit/export` |
| 재검증(retest) | `worker.create_retest()` + `_resolve_retest()` → `finding_review_history` 에 REPRODUCED/FIXED/INCONCLUSIVE |
| 실행 단위 증적 뷰어 | `runs/[id]` Evidence 탭 `EvidenceViewer`, `/traffic` |
| 모델 호출 지표 원천 | `model_calls`(duration_ms, ok, 토큰), 대시보드 `token_daily` |

**원칙 충돌 — 채택 안 함(사유 기록)**

- *자율 탐색 도구 호출·비용 하드 예산*: CLAUDE.md §5/§8-10 의 "자율 탐색은 하드리밋 없음" 결정과 정면 충돌.
  로컬 Ollama 라 비용 개념도 없음. 무의미 반복은 `blocked_streak`·중복 감지·벽시계 타임아웃이 이미 담당.
- *동시 실행 제한*: Worker 순차 실행이 설계 결정이라 해당 문제 자체가 없음.
- *AI 진단 지식베이스(과거 판정 재사용)*: §3 "관찰과 추론 구분", §9 확정 조건과 충돌 위험이 커서 보류(G7).

**진짜 공백 — 이번 계획의 대상**

1. 탐색 finding 에 중복 방지 키가 없다. `findings.duplicate_of`(0001)는 `src/` 어디서도 쓰이지 않고,
   `UNIQUE(run_id, run_checklist_item_id)` 는 체크리스트 항목이 NULL 인 탐색 finding 을 걸러내지 못한다
   (`worker._create_finding`, `worker.create_llm_finding` 둘 다 무조건 INSERT). 같은 지점의 같은 SQLi 가
   한 실행 안에서 여러 행이 될 수 있고, LLM finding 의 `title` 은 자유 문자열이라 비교 기준도 없다. → **G1**
2. `create_llm_finding()` 은 모델 하나가 실존 증거 id 만 인용하면 바로 `status='CONFIRMED'` 를 쓴다.
   현재 가드레일에서 가장 얇은 지점. → **G2**
3. CLAUDE.md §10 이 요구하는 "설명/대응방안 수정"이 없다(심각도·영향도는 D5·D7 로 대상에서 빠짐) — `POST .../review` 는
   `status` 만 바꾼다(`worker.set_finding_status`). → **G3**
4. `web/src/app/(main)/runs/[id]/page.tsx` 가 1,444줄 단일 파일(탭 컴포넌트 13개 동거). → **G4**
5. 증적→도구 호출→작업→탐색 노드→finding 의 출처 체인과, 실행을 가로지르는 자산 화면이 없다(데이터는 있음). → **G5**
6. 같은 자산의 이전/현재 실행 비교가 없다. G1 의 fingerprint 가 전제. → **G6**

### G-결정. 구현 전 사용자 확인 필요 사항

**전부 사용자 확정(2026-11-13)** — 남은 미결 사항 없음. 각 행의 "결정"이 구현 기준이며, 바꾸려면 이 표부터
고친 뒤 해당 단계를 수정한다.

| ID | 질문 | 결정 | 영향 단계 |
|---|---|---|---|
| D1 | 경로를 어디까지 같은 것으로 볼지 | **확정: 정확한 경로** — 쿼리스트링만 제거하고 경로 문자열은 그대로 비교(ID 세그먼트 치환·소문자화·끝 `/` 제거 모두 하지 않음). `/api/user/123/profile` 과 `/api/user/456/profile` 은 다른 finding. 잘못 합쳐지는 일이 없는 대신 객체 ID 마다 중복이 남는 것은 감수한다(사용자 선택, 권장안은 ID 치환이었음) | G1 |
| D2 | `vuln_class` 를 모르는 LLM finding(OTHER) 처리 | **확정: 중복 의심만 표시** — 자동 병합 없음(fingerprint NULL). 분류를 뺀 위치 해시 `locator_hash` 가 같은 finding 끼리 "중복 의심" 배지를 띄우고 사람이 한 번에 병합 | G1 |
| D3 | 같은 실행에서 REJECTED 된 finding 이 다시 관찰되면 | **확정: 새 종류 근거일 때만 재검토** — 재관찰 근거의 종류(RULE / LLM)가 그 finding 에 이미 있던 근거 종류에 없으면 NEEDS_REVIEW 로 재오픈하고 알림. 같은 종류면 REJECTED 유지, 이력·감사 이벤트만 기록 | G1 |
| D3b | **다른 실행**에서 기각된 것과 fingerprint 가 같은 finding 이 새 실행에서 나오면 | **확정: 아무것도 하지 않음** — 실행끼리 완전히 독립. 이전 기각 정보를 힌트로도 붙이지 않는다(권장안은 힌트 표시였음). G6 실행 비교 화면에서 기준 실행의 상태를 보여 주는 것은 이 결정과 별개로 유지 | G1, G6 |
| D1+ | D2 "중복 의심" 표시에만 ID 세그먼트 치환 경로를 쓸지 | **확정: 쓰지 않음** — 의심 표시도 D1 과 같은 정확한 경로 기준. 객체 ID 만 다른 같은 취약점은 목록에서 사람이 찾는다 | G1 |
| D4 | 교차 검증 모델 미지정 실행의 LLM finding 처리 | **확정: 현행 유지** — 검증 모델이 없으면 지금처럼 단일 모델이 `LLM_CONFIRMED`/`CONFIRMED`. 교차 검증은 실행별로 켜는 선택 기능. 알려진 위험(검증 모델을 지정하지 않으면 LLM 단독 확정이 그대로 남음)은 감수 — 대신 실행 생성 화면에 "교차 검증 없음" 안내 문구를 둔다(G2) | G2 |
| D5 | "영향도(impact)" 필드 신설 여부 | **확정: 만들지 않음** — `pentest_report.py` 에 영향도 출력 자리가 없고 회사 템플릿도 저장소 밖이라 확인 불가. 템플릿에 칸이 생기면 그때 컬럼 1개 + 편집 필드 1개로 추가 | G3 |
| D6 | 보고서 승인 후 finding 편집 허용 여부 | **확정: 편집 허용 + 보고서 경고** — 승인된 보고서에 "승인 이후 편집됨 — 재생성 필요" 표시 | G3 |
| D7 | finding 심각도(severity) | **확정: finding 의 심각도 개념 자체를 제거** — 저장·표시·필터·알림 기준·LLM 스키마에서 모두 뺀다. 기존 DB 값은 보존하고 사용만 중단. 체크리스트 **항목**의 원문 위험도(`checklist_items.severity`, `risk-1..5`)는 공식 기준 원문 속성이라 유지(CLAUDE.md §13 원본 임의 수정 금지, A1 때 원문 위험도를 별개 개념으로 남긴 것과 같은 판단) → **G-S** | G-S, G1, G2, G3 |

### G-S. Finding 심각도(severity) 제거 — P1, G1 보다 먼저 (D7) — **구현 완료(2026-11-13)**

**목표**: finding 에서 심각도 개념을 없앤다. finding 은 "무엇이(분류·위치) 어떤 근거로(증거·판정 주체) 어떤
상태인가"만 가진다. A1(도구 위험도 삭제)과 같은 방식으로 **강제·표시 로직은 지우고, 기존 데이터와 공식 기준
원문은 보존**한다. G1 이 `vuln_class` 를 도입하므로 심각도가 하던 "분류·집계" 역할은 분류로 대체한다.

**구현 결과(계획과 달라진 점)**: 아래 "처리" 표의 "→ `vuln_class` 로 교체" 항목들(대시보드 `by_severity`, 발견
사항 내보내기 열, `?severity=` 필터)은 **교체하지 않고 그냥 제거**했다 — `vuln_class` 는 아직 G1 에서 도입할
컬럼이라 이 단계에는 존재하지 않는다(현재는 RULE 경로의 지역 변수 `vclass` 뿐, DB 컬럼도 LLM/체크리스트
경로의 분류값도 없음). G1 이 `findings.vuln_class` 를 실제로 추가하면 그때 대시보드 카드·내보내기 열·필터를
새로 붙인다 — 지금 억지로 만들면 G1 때 다시 갈아엎어야 하는 중복 작업이라 범위에서 뺐다. 마이그레이션
0028 적용. 전체 테스트 313 passed(신규 `test_severity_retired.py` 6건 포함), TypeScript 컴파일·브라우저
수동 확인(대시보드/발견 사항/실행 상세/알림 설정)에서 심각도 UI 전부 사라진 것과 기능 정상 동작 확인.
`config/mcp_servers.json` 류와 달리 이 작업은 이 PC 에 국한되지 않는 코드 변경이라 커밋에 포함.

**조사 결과(커밋 `fbc353c`)** — finding 심각도가 쓰이는 곳 전부:

| 위치 | 현재 용도 | 처리 |
|---|---|---|
| `findings.severity`(0001, NOT NULL) | 저장 | NOT NULL 해제, 새 행은 쓰지 않음. 기존 값 보존 |
| `worker._create_finding()`(worker.py:509-511) | `signals.SEVERITY[vclass]` 기록 | 컬럼 제외 |
| `worker.create_llm_finding()`(worker.py:251-269) | 인자·INSERT | 인자·컬럼 제거 |
| `worker._run_checklist()`(worker.py:456-459), `cli.py:392-396` | 체크리스트 FAIL → finding 에 항목 위험도 복사 | 복사 중단(원문 위험도는 `checklist_items` 에 그대로 있음) |
| `audit/signals.py:286` `SEVERITY` | 신호 분류별 기본 심각도 | 삭제 |
| `explore.py:45-47` `_FINDING_ITEM` | LLM 출력 스키마 required | 필드 제거 + 시스템 프롬프트 문구 정리 |
| `explore.py:527,533` | LLM finding 생성·알림 | 인자 제거 |
| `notify.py:47-69` `_SEVERITY_RANK`·`_passes_severity`·`notify_finding_confirmed(severity=)` | 채널별 최소 심각도 필터, 알림 본문 | 필터 폐지(확정 알림은 활성 채널 전부로), 본문에서 제거 → 본문에 `vuln_class` 추가 |
| `schemas.py:296` `NOTIFY_CHANNEL.min_severity` | 알림 설정 검증 | **스키마에는 남기되 무시**(`additionalProperties: False` 라 지우면 기존 `notify.json` 이 검증 실패함). `doctor` 가 "min_severity 는 더 이상 쓰이지 않음" 경고 |
| `admin_notify.py:26,62,93-105` | min_severity 조회·저장 | API 필드 제거, 저장 시 기존 키도 지움 |
| `findings.py:20` `_EXPORT_COLS`, `findings.py:107` 알림 호출 | 내보내기 열, 알림 인자 | 열 제거(→ `vuln_class` 추가), 인자 제거 |
| `global_views.py:16-28` | `?severity=` 필터 | 제거 → `?vuln_class=` 필터 |
| `dashboard.py:21-23,45` `by_severity` | 확정 finding 심각도별 집계 | `by_vuln_class` 로 교체 |
| `cli.py:517` `finding list` | `[severity]` 출력 | `[vuln_class]` 출력 |
| `reporting.py:28` Reporter 다듬기 프롬프트 | "severity 를 추가하지 말 것" 문구 | 문구만 정리(동작 동일). 자율 탐색 보고서(`pentest_report`)는 원래 finding 심각도를 쓰지 않음 — 확인함 |
| 웹: `lib/api.ts:103,239,466,472`, `findings/page.tsx`(필터·정렬·열), `runs/[id]/page.tsx:218,303,398-402,431,462,485`(요약·필터·정렬·열), `dashboard/page.tsx:74,104-137`, `FindingPanel.tsx:231`, `settings/NotificationsSection.tsx`(최소 심각도 선택·안내 문구), `lib/labels.ts:27-39`(`SEVERITY_ORDER`·라벨) | 표시·필터·정렬 | 심각도 열·필터·정렬 제거 → 분류(`vuln_class`) 열·필터, 정렬은 상태 → 최근 관찰 순. `SEVERITY_ORDER` 와 심각도 라벨 삭제 |

**유지(지우지 않음)**
- `checklist_items.severity` 와 `audit/importer.py:170`(`risk-1..5`), `audit/schemas.py:233` 체크리스트 항목 스키마,
  `audit/report.py` 체크리스트 보고서의 "심각도" 열(18-19, 123, 154-155, 209, 222-227) — 전부 **공식 평가기준
  원문 항목의 위험도**이고 finding 판정이 아니다. 체크리스트 보고서는 이 값을 `checklist_items` 에서 읽으므로
  finding 쪽 변경과 무관하게 그대로 동작한다.
- `findings.severity` 컬럼과 기존 값(삭제·백필 없음, 기존 데이터 보존 원칙 §11).

**DB — `migrations/0028_finding_severity_retired.sql`**
```sql
-- D7: finding 심각도 개념 폐지. 값은 보존하고 새 행에는 쓰지 않는다(체크리스트 항목 원문 위험도는 별개, 유지).
ALTER TABLE findings ALTER COLUMN severity DROP NOT NULL;
COMMENT ON COLUMN findings.severity IS 'retired 2026-11 (D7): 읽기 전용 과거 값. 새 finding 은 NULL';
```

**문서**: CLAUDE.md §10 검토자 작업 목록에서 "심각도/영향도 수정" 삭제, README §4 의 `finding list` 설명·
§2 의 `notify.json` 설명에서 심각도 언급 정리. PRODUCT.md 는 심각도 언급 없음(확인함).

**테스트** — 기존 테스트 중 severity 를 쓰는 12개 파일 수정: `test_autonomous_run.py`, `test_dashboard_api.py`,
`test_finding_review.py`, `test_findings_export.py`, `test_llm_finding.py`, `test_notify.py`(min_severity 필터 →
"설정에 남아 있어도 무시되고 전 채널로 감" 으로 바뀜), `test_real_mcp_sqli.py`, `test_retest_verdict.py`,
`test_rule_overlays.py`, `test_settings_menus.py`, `test_triggers.py`, fixture
`tests/fixtures/checklist/versions/sample-local-config/0.1.0.json`(체크리스트 항목 severity 는 **유지** — 수정
불필요할 수 있음, 확인 후 판단). 신규 `test_severity_retired.py`: 새 finding 3경로(규칙·LLM·체크리스트 FAIL)
모두 severity NULL, 기존 행 값 보존, LLM 응답에 severity 필드가 들어 있으면 `_FINDING_ITEM` 스키마 위반으로
거부되는지(`additionalProperties: False` 유지 확인), min_severity 가 남은 notify.json 이 검증을 통과하고 doctor
가 경고를 내는지.

**완료 기준**: `grep -rn "severity" src web/src` 결과가 체크리스트 항목 경로(`importer.py`, `report.py`,
`schemas.py` 체크리스트·알림 deprecated 항목, `runs.py:117-120` 체크리스트 등록)만 남음 + 전체 테스트 통과 +
브라우저에서 발견 사항 목록·실행 상세·대시보드·알림 설정에 심각도가 보이지 않는지 확인.

### G1. Finding fingerprint 와 중복 제거 — P1 — **구현 완료(2026-11-13)**

**구현 결과(계획과 달라진 점)**: `upsert_exploration_finding(conn, cfg, run_id, asset_id, ...)` — 계획에
`cfg` 가 빠져 있었는데 D3 재오픈 알림(`notify.notify_finding_reopened`)이 `cfg.home` 으로 `notify.json`
을 읽어야 해서 추가했다. 반환값도 `finding_id` 하나가 아니라 `(finding_id, created)` 로 바꿨다 — 새로
만들었는지를 호출자가 알아야 "최초 확정" 이력/알림을 한 번만 남기고, 병합된 경우 중복으로 다시 남기지
않을 수 있어서다. `_create_finding` 은 병합된 경우에도 `exploration_anchors` 로 기존 finding_node 를 찾아
새 `proves` 엣지만 긋는다(병합돼도 그 fact 가 이 finding 을 뒷받침한다는 사실은 남겨야 함 — 계획엔
명시 안 됐지만 G5 출처 체인과 일관되게 자연스러운 확장). 마이그레이션 0029 적용, 전체 테스트
333 passed(신규 3개 파일 24건 포함), TypeScript 컴파일·브라우저로 발견 사항 패널(위치/발생 횟수/근거
종류/중복 의심 섹션) 확인.

**목표**: 같은 실행에서 같은 자산·같은 취약점 클래스·같은 주입 지점이 다시 관찰되면 새 finding 을 만들지 않고
기존 finding 에 증거만 더한다. 실행을 가로질러서도 같은 식별자를 써서 G6 비교의 기준이 되게 한다.

**fingerprint 정의**
```
fingerprint  = sha256( asset_id | vuln_class | METHOD | path | sorted(param_names) )   -- 자동 병합 기준
locator_hash = sha256( asset_id |              METHOD | path | sorted(param_names) )   -- "중복 의심" 기준(D2)
```
- `path` 는 D1 에 따라 **쿼리스트링만 떼어 낸 원래 경로 문자열**이다. 퍼센트 인코딩도 풀지 않는다(풀면
  `%2F` 와 `/` 가 같아지는 등 서로 다른 요청이 합쳐질 수 있음).
- `fingerprint` 는 `vuln_class` 가 7개 신호 분류(`signals.SIGNALS`) 중 하나일 때만 만든다. `OTHER` 이거나
  체크리스트 finding 이면 NULL.
- `locator_hash` 는 분류와 무관하게 위치를 얻을 수 있으면 항상 만든다. 같은 위치에서 분류가 다른 finding
  (예: OTHER 와 SQLI, 또는 OTHER 두 건)을 사람에게 "중복 의심"으로 보여 주는 용도이고, 자동 병합에는 쓰지 않는다.
- `asset_id` 를 넣는 이유: `assets` 가 `UNIQUE(company, kind, value)`(0015)라 회사 격리가 자동으로 따라온다.
  `run_id` 는 넣지 않는다 — 실행을 가로지르는 동일성 판단(G6)에 그대로 쓰기 위해.
- `METHOD`/`path`/`param_names` 는 **Python 이 증거의 원 인자에서 추출**한다. LLM 이 적은
  값은 쓰지 않는다(신뢰 경계 유지, §8-5).
  - 원시 HTTP 요청이 있으면 `signals._raw_http_request(args)` 의 요청 줄에서 메서드·경로를 얻는다.
  - 없으면 `args` 의 `url` 류 값에서 경로를 얻고 메서드는 `GET` 으로 둔다.
  - `param_names` 는 `signals._INJECTION_PATTERNS` 에 걸리는 값을 가진 키 이름들(새 헬퍼, 아래).
- 추출 실패(경로도 매개변수도 못 얻음) 시 fingerprint 는 NULL — 중복 제거 대상에서 빠지고 기존처럼 새 행.
  "모르면 합치지 않는다"가 기본(잘못 합쳐 증거가 묻히는 쪽이 중복보다 나쁨).

**DB — `migrations/0029_finding_fingerprint.sql`**
```sql
ALTER TABLE findings ADD COLUMN vuln_class       text;          -- SQLI/XSS/.../OTHER, 체크리스트 finding 은 NULL
ALTER TABLE findings ADD COLUMN fingerprint      text;
ALTER TABLE findings ADD COLUMN locator          jsonb NOT NULL DEFAULT '{}';  -- {method, path, params} 표시용
ALTER TABLE findings ADD COLUMN occurrence_count integer NOT NULL DEFAULT 1;
ALTER TABLE findings ADD COLUMN last_seen_at     timestamptz NOT NULL DEFAULT now();
ALTER TABLE findings ADD COLUMN locator_hash     text;          -- D2 "중복 의심" 묶음
-- D3: 이 finding 을 뒷받침한 근거 종류 집합. 'RULE'(결정론적 신호) | 'LLM'(LLM 주장). 사람 확정은 상태 이력에 이미 남음.
ALTER TABLE findings ADD COLUMN evidence_kinds   text[] NOT NULL DEFAULT '{}';
UPDATE findings SET evidence_kinds = CASE verification
    WHEN 'RULE_CONFIRMED' THEN ARRAY['RULE'] WHEN 'LLM_CONFIRMED' THEN ARRAY['LLM'] ELSE '{}' END;

-- 백필: _create_finding 이 남긴 제목 형식("탐색 기반 발견: <CLASS>")에서만 vuln_class 를 복원한다.
-- fingerprint 는 백필하지 않는다 — 과거 행의 주입 지점을 확실히 복원할 수 없음(모르면 합치지 않음).
UPDATE findings SET vuln_class = substring(title FROM '^탐색 기반 발견: (\w+)$')
 WHERE run_checklist_item_id IS NULL AND title ~ '^탐색 기반 발견: \w+$';

CREATE UNIQUE INDEX findings_run_fingerprint_live
    ON findings (run_id, fingerprint) WHERE fingerprint IS NOT NULL AND duplicate_of IS NULL;
CREATE INDEX ON findings (fingerprint) WHERE fingerprint IS NOT NULL;   -- G6 실행 간 조회용
CREATE INDEX ON findings (run_id, locator_hash) WHERE locator_hash IS NOT NULL AND duplicate_of IS NULL;
```
기존 행 삭제 없음(추가 컬럼 + 제목 기반 vuln_class·verification 기반 evidence_kinds 백필만).
`finding_evidence`/이력 테이블 무변경.

**코드**
- 새 모듈 `src/diagnostic_workbench/fingerprint.py` — DB·LLM 의존 없는 순수 함수만:
  - `strip_query(path) -> str` (D1: 쿼리스트링 제거만, 나머지는 원문 유지)
  - `locate(args: dict) -> dict | None` → `{"method", "path", "params"}`
  - `compute(asset_id, vuln_class, args) -> tuple[str | None, str | None, dict]` → `(fingerprint, locator_hash, locator)`
- `src/audit/signals.py` — `injection_params(args) -> list[str]` 추가(기존 `_INJECTION_PATTERNS`·
  `_flatten_strings` 재사용). 기존 함수 동작 변경 없음.
- `src/diagnostic_workbench/worker.py`
  - 새 `upsert_exploration_finding(conn, run_id, asset_id, *, vuln_class, args, evidence_kind, insert_fn,
    evidence_ids, actor)` (`evidence_kind` 는 `'RULE'` 또는 `'LLM'`):
    `SELECT ... FOR UPDATE` 로 `(run_id, fingerprint, duplicate_of IS NULL)` 기존 행을 찾고,
    - 있으면: `finding_evidence` 에 `ON CONFLICT DO NOTHING` 으로 증거 추가, `occurrence_count += 1`,
      `last_seen_at = now()`, `finding_review_history` 에 `old=new=현재 상태`,
      `reason='동일 지점 재관찰(증거 N건 추가, 근거 종류 <kind>)'`, `actor='system:dedup'` 1행.
      REJECTED 가 아니면 **상태는 바꾸지 않는다.**
    - 기존 행이 REJECTED 면 D3 규칙:
      - `evidence_kind ∉ evidence_kinds` (사람이 기각할 때 없던 종류의 근거) → 기존
        `set_finding_status(..., 'NEEDS_REVIEW', reason='기각 후 새 종류 근거(<kind>) 관찰 — 재검토 필요',
        actor='system:dedup')` 로 재오픈(이력은 그 함수가 남김), 감사 이벤트 `finding_reopened_new_evidence_kind`,
        새 `notify.notify_finding_reopened()`(기존 `notify_finding_confirmed` 와 같은 웹훅 채널 재사용. 심각도
        필터는 G-S 로 폐지돼 활성 채널 전부로 감).
      - `evidence_kind ∈ evidence_kinds` (사람이 이미 본 종류) → REJECTED 유지, 위 재관찰 이력 + 감사 이벤트
        `finding_reobserved_after_reject` 만.
      - 재오픈 뒤 다시 기각되면, 그때는 두 종류 모두 `evidence_kinds` 에 들어 있으므로 같은 근거로 또 열리지 않는다
        (같은 오탐이 기각할 때마다 다시 열리는 루프 방지).
    - 어느 분기든 끝에 `evidence_kinds = evidence_kinds ∪ {evidence_kind}`.
    - D3b: 이 함수는 **같은 run_id 안에서만** 찾는다. 다른 실행의 같은 fingerprint 는 조회하지도 참조하지도 않는다.
    - 없으면: 기존 INSERT 경로를 그대로 타고 새 컬럼만 채운다. 동시 삽입 경합은 부분 UNIQUE 인덱스가
      막으므로 `UniqueViolation` 시 재조회 후 "있으면" 분기로 한 번만 재시도.
  - `_create_finding()`: 위 함수 경유로 변경(`vuln_class` 는 이미 인자로 받음, args 는 `it` 의 호출 인자).
  - `create_llm_finding()`: `vuln_class` 인자 추가. 주입 지점은 **인용한 첫 증거의 `evidence.args`** 에서
    추출. `vuln_class == 'OTHER'` 면 D2 대로 fingerprint NULL(자동 병합 안 함) — 이때도 `locator_hash` 는 채운다.
    G2(교차 검증)가 붙으면 이 경로의 `evidence_kind` 는 `'LLM'` 그대로다(교차 검증은 판정 상태만 바꿈).
- 중복 의심 조회(D2) — `findings.py`
  - 목록 응답에 finding 별 `suspected_duplicates`(같은 run·같은 `locator_hash`·`duplicate_of IS NULL`·자기 자신
    제외 건수)를 붙인다. 자동 병합(fingerprint 일치)된 것은 이미 한 행이라 여기 나오지 않는다.
  - `GET /runs/{run}/findings/{id}/similar` → 그 후보 목록(제목·분류·상태·증거 수).
- `src/diagnostic_workbench/explore.py` — `_FINDING_ITEM` 스키마에 `"vuln_class": {"enum": [*signals.SIGNALS, "OTHER"]}`
  를 required 로 추가, `_report_llm_finding()` 이 그대로 넘김. 시스템 프롬프트에 한 줄 설명 추가.
- 수동 병합/해제 — `src/webapi/routers/findings.py`
  - `POST /runs/{run}/findings/{id}/merge` `{into, reason}`: 같은 run, 대상이 자신이 아님, 대상이 이미
    중복이 아님(체인 금지)을 확인. `duplicate_of=into` 설정, 원본의 증거를 대상에도 링크(원본 링크는
    보존), 양쪽 `finding_review_history` 에 기록, 감사 이벤트 `finding_merged`.
  - `POST /runs/{run}/findings/{id}/unmerge` `{reason}`: `duplicate_of=NULL`, 이력 기록. 증거 링크는 되돌리지
    않는다(추가만 하는 원칙).
- 목록·보고서에서 중복 제외: `findings.py` 목록과 `global_views.py` `/api/findings` 에 `include_duplicates`
  (기본 false), `reporting._findings_for_pentest_report()`(reporting.py:259) 조건에 `AND f.duplicate_of IS NULL`.

**UI** — `FindingPanel.tsx`: 위치(locator)·발생 횟수·최근 관찰 시각·근거 종류(규칙/LLM) 표시, "다른
finding 으로 병합" 선택 상자(같은 `locator_hash` 후보를 맨 위에), 병합된 finding 은 목록에서 기본 숨김 +
"중복 N건" 배지. 목록 행에 `suspected_duplicates > 0` 이면 "⚠ 중복 의심 N건" 배지(텍스트 포함, 색만으로
구분하지 않음) — 클릭하면 후보 목록과 "이 finding 으로 병합" 버튼. D3 로 재오픈된 finding 은 "기각 후 재관찰"
배지와 재오픈 사유를 상단에 표시.

**테스트**
- 신규 `tests/unit/test_finding_fingerprint.py`: 쿼리 제거, **경로는 원문 유지**(`/user/1` ≠ `/user/2`,
  `/Admin` ≠ `/admin`, `/a/` ≠ `/a`, `%2F` 미해석), 원시 HTTP 요청·url 인자 양쪽, 매개변수 순서 무관성,
  OTHER 면 fingerprint None·locator_hash 있음, 추출 실패 시 둘 다 None.
- 신규 `tests/unit/test_finding_dedup_db.py`: 같은 신호 2회 → finding 1행·증거 2건·occurrence 2·이력 1행 추가;
  다른 매개변수 → 2행; 다른 실행 → 각각 1행이지만 같은 fingerprint, 서로 참조 없음(D3b);
  OTHER 두 건 같은 위치 → 2행·서로 `suspected_duplicates=1`; 병합/해제 API; 보고서 대상에서 중복 제외.
- D3 전용 `tests/unit/test_finding_reject_reobserve.py`:
  LLM 근거로 생긴 finding 기각 → RULE 신호 재관찰 → NEEDS_REVIEW·이력·감사 이벤트·알림 1회;
  RULE finding 기각 → 같은 RULE 재관찰 → REJECTED 유지·알림 없음;
  재오픈 후 다시 기각 → RULE·LLM 어느 쪽 재관찰에도 다시 열리지 않음.
- 수정: `test_signal_promotion_db.py`, `test_sqli_boolean_diff_db.py`, `test_llm_finding.py`(vuln_class 인자).

**완료 기준**: 위 테스트 PASS + 기존 전체 테스트 회귀 없음 + 실제 Burp/Playwright 로 같은 엔드포인트를 두 번
찌르는 로컬 실행에서 finding 1건으로 남는지 브라우저로 확인.

### G2. LLM 판정 교차 검증 게이트 — P1

**목표**: LLM 이 제안한 finding 은 **다른 모델이 같은 증거를 독립적으로 보고 동의할 때만** `LLM_CONFIRMED`.
의견이 갈리거나 검증 모델이 실패하면 `NEEDS_REVIEW` 로 사람에게 넘긴다. 정책 코드는 새로 만들지 않는다 —
`create_llm_finding()` 의 상태 결정만 바꾼다.

**DB — `migrations/0030_llm_cross_check.sql`**
```sql
-- 실행 생성 시 고정(autonomy·llm_profile_name 과 같은 방식). NULL = 교차 검증 안 함(D4: 현행 동작).
ALTER TABLE runs ADD COLUMN verifier_model text;

-- 단일 모델 제안 상태(사람 검토 대기)를 구분하는 판정 주체 값 추가.
ALTER TABLE findings DROP CONSTRAINT findings_verification_check;
ALTER TABLE findings ADD CONSTRAINT findings_verification_check CHECK (
    verification IN ('RULE_CONFIRMED', 'REVIEWER_CONFIRMED', 'LLM_CONFIRMED', 'LLM_PROPOSED'));

-- 모델별 판정 기록(추가 전용). LLM 성능 비교(판정 일치율)의 원천 데이터도 된다.
CREATE TABLE finding_llm_votes (
    id           bigserial PRIMARY KEY,
    finding_id   uuid NOT NULL REFERENCES findings(id),
    model        text NOT NULL,
    stage        text NOT NULL CHECK (stage IN ('proposer', 'verifier')),
    verdict      text NOT NULL CHECK (verdict IN ('CONFIRMS', 'REFUTES', 'INSUFFICIENT', 'ERROR')),
    rationale    text NOT NULL DEFAULT '',
    evidence_ids uuid[] NOT NULL DEFAULT '{}',
    model_call_id bigint REFERENCES model_calls(id),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER finding_llm_votes_append_only BEFORE UPDATE OR DELETE ON finding_llm_votes
    FOR EACH ROW EXECUTE FUNCTION forbid_change();
```

**흐름 (`worker.create_llm_finding` 재구성)**
1. 기존과 동일하게 인용 증거 실존 확인 → 하나도 없으면 기록 안 함.
2. `run.verifier_model` 이 NULL 이면 현행 그대로(`LLM_CONFIRMED`/`CONFIRMED`) + proposer 표 1행만 기록.
3. 있으면 finding 을 먼저 `LLM_PROPOSED`/`NEEDS_REVIEW` 로 INSERT(G1 upsert 경유) → proposer 표 기록 →
   새 `explore.verify_llm_finding(ctx, finding, evidence_ids)` 호출:
   - 모델: `explore.make_llm_for_spec(ctx, run.verifier_model)` 재사용(신규 클라이언트 코드 없음).
   - 입력: 주장(`vuln_class`, `title`, 대상, locator)과 인용 증거 본문(`evidence.read_bytes`, 길이 제한,
     `mask_secrets` 적용). **1차 모델의 rationale 은 주지 않는다** — 앵커링을 줄여 독립 판정에 가깝게.
     증거 본문은 신뢰 불가 데이터로 감싸 전달(§8-5, 기존 프롬프트의 데이터 경계 표기 재사용).
   - 출력 스키마 `LLM_VERIFY`: `{verdict: CONFIRMS|REFUTES|INSUFFICIENT, rationale, evidence_ids}`.
     Python 이 `evidence_ids ⊆ 제공한 증거` 를 확인, 아니면 `INSUFFICIENT` 로 취급.
   - `CONFIRMS` → `UPDATE ... verification='LLM_CONFIRMED', status='CONFIRMED'` + 이력
     (`actor='llm:<proposer>+llm:<verifier>'`) + 기존 `notify_finding_confirmed`.
   - 그 외/`LLMError` → 상태 유지(NEEDS_REVIEW), 이력에 사유. 알림 없음.
4. 감사 이벤트 `llm_finding_cross_checked {finding_id, proposer, verifier, verdict}`.

**제약 검증 (`src/webapi/routers/runs.py` 생성 API, `cli.py run create --verifier`)**: 검증 모델 spec 이
proposer(planner 역할 모델)와 같으면 422 — 같은 모델 두 번은 교차 검증이 아니다. 모델 존재 여부는
`llm-profiles --check` 와 같은 경로로 확인.

**프롬프트**: `prompts.py` 의 analyst 역할 그룹(prompts.py:148)에 `verifier_system` 등록 → 기존 프롬프트
편집·버전 이력(0021) 화면에서 그대로 수정 가능.

**UI**: `runs/new` 에 "교차 검증 모델(선택)" 선택 상자(기존 역할별 모델 선택 컴포넌트 재사용). D4 에 따라
비워 두면 막지는 않되, 선택 상자 아래에 "교차 검증 없음 — LLM 이 혼자 낸 finding 도 바로 확정됩니다"를
텍스트로 표시하고, 실행 상세 요약에도 "교차 검증: 없음/모델명"을 보여 준다(선택 사실을 숨기지 않음).
`FindingPanel.tsx` 에 모델별 표(제안/검증, 판정, 근거, 인용 증거) 표시. 상태 배지에 `LLM_PROPOSED` 를
"단일 모델 제안"으로 표기(PRODUCT.md: 화면 용어 한국어 통일).

**테스트**: 신규 `tests/unit/test_llm_cross_check.py` — 가짜 LLM 두 개로 동의/반박/불충분/예외/인용 위조
각각의 상태·이력·표·알림 여부; verifier NULL 이면 기존 동작과 완전히 같음(기존 `test_llm_finding.py` 무변경
통과로 확인); 같은 모델 지정 시 422.

### G3. 검토자 편집(제목·근거·대응방안)과 수정 이력 — P1 — **구현 완료(2026-11-14)**

계획대로 구현. `migrations/0031_finding_revisions.sql`(`finding_revisions` 추가전용 테이블 + `findings.
human_edited`), `worker.edit_finding()`(허용 밖 필드·빈 사유 거부, 값이 같으면 기록 안 함), 웹 API
`POST .../edit`·`GET .../revisions`, `reporting._findings_for_pentest_report()`가 `human_edited=true`
finding 은 `llm=None`과 같은 경로로 Reporter 다듬기를 건너뜀, `GET .../report` 응답에 D6의 `stale`/
`edited_after_approval`(승인 시각 이후 `finding_revisions` 건수). UI: `FindingPanel.tsx`에 편집
폼(`EditSection`)·수정 이력(`RevisionHistory`)·"사람이 수정함" 배지, `ReportTab`에 stale 경고 배지.
테스트: `test_finding_edit.py`(6건: 필드별 이력, 무변경 무기록, 사유 누락 거부, 허용 밖 필드 거부, 추가전용
트리거, Reporter 다듬기 건너뛰기), `test_report_api.py`에 stale 라운드트립 1건 추가(회사 템플릿 필요,
이 환경은 skip). 전체 347건 통과(기존 무관 실패 1건 제외). 브라우저로 생성→수정→이력 표시까지 실제 확인.

**목표**: CLAUDE.md §10 의 미구현 요구사항. 원문은 지우지 않고, 누가 언제 왜 무엇을 바꿨는지 모두 남긴다.
편집 대상은 **제목·근거(rationale)·대응방안(remediation) 세 필드뿐**이다 — 심각도는 G-S(D7)로 개념이
없어졌고, 영향도는 D5 로 만들지 않는다.
"Report Studio"(브라우저 Word 미리보기·페이지 편집)는 docx 렌더링 비용 대비 효과가 낮아 채택하지 않고,
**보고서에 들어갈 내용 자체를 DB 에서 고치는 것**으로 같은 목적을 달성한다.

**DB — `migrations/0031_finding_revisions.sql`**
```sql
CREATE TABLE finding_revisions (
    id          bigserial PRIMARY KEY,
    finding_id  uuid NOT NULL REFERENCES findings(id),
    field       text NOT NULL CHECK (field IN ('title', 'rationale', 'remediation')),
    old_value   text NOT NULL,
    new_value   text NOT NULL,
    reason      text NOT NULL,
    actor       text NOT NULL,
    changed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER finding_revisions_append_only BEFORE UPDATE OR DELETE ON finding_revisions
    FOR EACH ROW EXECUTE FUNCTION forbid_change();
ALTER TABLE findings ADD COLUMN human_edited boolean NOT NULL DEFAULT false;
```
(D5: 영향도는 만들지 않는다. 나중에 템플릿에 칸이 생기면 새 마이그레이션으로 `findings.impact` 컬럼과 CHECK
값을 추가 — 적용된 이 파일은 고치지 않는다.)

**코드**
- `worker.py` 에 `edit_finding(conn, finding_id, changes: dict, reason, *, actor)`: 행 잠금 → 바뀐 필드만
  `finding_revisions` 에 1행씩 → `findings` 갱신 + `human_edited=true` → 감사 이벤트 `finding_edited`.
  `reason` 빈 문자열 거부. 값이 같으면 기록하지 않음.
- `changes` 에 세 필드 외의 키(예: 과거 습관대로 보낸 `severity`)가 있으면 422 로 거부 — 조용히 무시하지 않는다.
- API: `POST /runs/{run}/findings/{id}/edit` `{changes, reason}`, `GET .../revisions`.
- CLI: `finding edit <run> <id> [--title ..] [--rationale-file ..] [--remediation-file ..] --reason .. --editor ..`
  (CLI 단독 동작 유지).
- 보고서: `reporting._polish_finding_text()`(Reporter 에이전트 다듬기)는 `human_edited=true` 인 finding 은
  **건너뛴다** — 사람이 확정한 문장을 LLM 이 다시 바꾸지 않게. 보고서 notes 에 "검토자 수정 반영" 표기.
- D6(편집 허용 + 경고): 승인된 보고서 파일마다, 그 승인 시각(`audit_events.event='report_approved'`,
  runs.py:592-602 가 이미 읽는 값) 이후에 그 실행의 `finding_revisions` 가 있으면 `GET .../report` 응답에
  `stale: true` 와 `edited_after_approval: <건수>`. 편집 자체는 막지 않는다. 승인 기록은 감사 이벤트라 지우거나
  되돌리지 않는다(재생성한 새 파일을 다시 승인하는 흐름).
  UI(`ReportTab`): 해당 파일 옆에 "⚠ 승인 이후 finding N건 편집됨 — 재생성 필요" 텍스트 배지.

**UI**: `FindingPanel.tsx` 에 편집 모드(필드별 원문/현재값 비교, 사유 필수 입력), "수정 이력" 목록.
PRODUCT.md 원칙 3 에 따라 편집 화면 옆에 연결된 증거 목록을 함께 둔다.

**테스트**: 신규 `tests/unit/test_finding_edit.py` — 필드별 이력, 사유 누락 거부, 허용 밖 필드(`severity` 등)
거부, 이력 테이블 UPDATE/DELETE 거부(트리거), 다듬기 건너뛰기, 승인 후 편집 시 편집은 성공하고 stale·건수 표시,
승인 전 편집은 stale 아님. `test_report_api.py` 보강.

### G4. 실행 상세 화면 분리(동작 변경 없음) — P2, G5 착수 전 선행

- `web/src/app/(main)/runs/[id]/page.tsx`(1,444줄)의 탭 컴포넌트(`FindingsTab`, `BacklogTab`, `EvidenceTab`,
  `AssetsTab`, `TriggersTab`+`NewTriggerForm`, `GraphTab`, `TrafficTab`, `ChatTab`, `ActivityTab`,
  `ServerLogTab`, `ReportTab`)를 `runs/[id]/_tabs/<이름>.tsx` 로 옮기고, `RunControls`/`DeletedBanner`/
  `Summary` 는 `runs/[id]/_parts/` 로. `page.tsx` 에는 탭 전환과 폴링만 남긴다.
- 순수 이동만 한다 — 문구·스타일·폴링 주기(4초/2초)·API 호출 변경 금지. 이동과 기능 변경을 한 커밋에 섞지 않는다.
- 완료 기준: `npm run lint`, `npm run build` 통과 + 브라우저로 탭 11개 각각 열어 이전과 같은지 확인.

**구현 완료(2026-11-14)** — 계획대로 순수 이동만 수행. `page.tsx`(1,432줄)를 `_shared.ts`(공용 타입·상수·
`useAssets`/`parseJsonOr`), `_parts/{RunControls,DeletedBanner,Summary}.tsx`, `_tabs/{FindingsTab,
BacklogTab,EvidenceTab,AssetsTab,TriggersTab,GraphTab,TrafficTab,ChatTab,ActivityTab,ServerLogTab,
ReportTab}.tsx` 로 분리하고 `page.tsx` 에는 `RunDetailBody`/`RunDetailPage`(탭 전환·폴링)만 남김.
`npx tsc --noEmit`·`npm run build` 모두 오류 없이 통과, 실제 실행을 하나 만들어 탭 11개를 모두 열어
문구·빈 상태·폴링이 이전과 동일함을 확인 후 테스트용 실행은 소프트 삭제로 정리. 문구·스타일·폴링 주기·
API 호출 변경 없음(순수 이동). 백엔드(Python) 변경이 없어 전체 테스트는 재실행하지 않음.

### G5. 증거 출처 체인과 전역 자산 화면 — P2

**G5-a. 증거 출처 체인** — 새 마이그레이션 없음(기존 외래키로 모두 연결됨).
- `GET /api/runs/{run}/evidence/{id}/provenance` → 한 응답에:
  `evidence` ← `tool_invocations.evidence_id`(도구·마스킹된 인자·정책 판정·사유) ← `backlog_items`(작업 사유)
  ← `exploration_nodes`(+`exploration_edges` 를 goal 까지 거슬러 올라감, 노드별 origin: llm/trigger/enrich/worker)
  → `finding_evidence` → `findings`(+ G2 의 표). 노드마다 `kind: "observed" | "inferred"` 를 붙인다:
  증거·도구 호출·규칙 판정 = observed, LLM 제안 rationale·LLM finding = inferred.
- UI: 증거 뷰어 옆 패널에 세로 체인으로 표시. observed/inferred 를 색과 **텍스트 라벨 둘 다**로 구분
  (PRODUCT.md 원칙 1, 접근성: 색에만 의존하지 않음).
- 테스트: `test_evidence_provenance_api.py` — 탐색 경로/트리거 경로/재검증 경로 각각 체인이 끊기지 않는지.

**G5-b. 전역 자산 화면** — 새 마이그레이션 없음.
- `GET /api/assets?company=&kind=&q=` : 자산별 관찰 실행 수(`run_assets`), 상태별 finding 수(중복 제외),
  최근 관찰 시각, `verification`(SCOPE_DECLARED/OBSERVED/UNVERIFIED).
- `GET /api/assets/{id}` : `asset_edges` 양방향, 실행 이력, 실행별 finding 목록(fingerprint 기준 묶음).
- 프론트: `/assets`(표 + 필터), `/assets/[id]`(상세 + 관계 목록). 기존 `GraphTab` 그래프 컴포넌트를 재사용해
  자산 중심 1-hop 그래프. 사이드바 "작업" 그룹에 "자산" 추가.
- 범위 밖(이번에 안 함): OS·기술 스택 구조화 저장 — 현재 담을 구조화된 자리가 없어 별도 설계가 필요.

**구현 완료(2026-11-14)** — 계획대로 두 읽기 전용 API + 프론트 화면만 추가, 마이그레이션 없음.
- G5-a: `traces.get_evidence_provenance()`(`src/diagnostic_workbench/traces.py`) + `GET /api/runs/{run}/evidence/{id}/provenance`
  (`src/webapi/routers/runs.py`). `run_tool()`/`record_invocation()`이 탐색·트리거·자동보강·재검증 모든
  경로에서 `tool_invocations.backlog_item_id` 를 항상 채운다는 점을 이용해 evidence → tool_invocation →
  backlog_item → exploration_node(goal 까지) 체인 하나로 네 경로를 모두 커버함(계획에 적었던
  exploration_anchors 역방향 조회는 실제로 도달 불가능한 경로라 구현 중 제거). origin=llm 노드만 rationale
  을 inferred 로 분리 표시, 나머지(목표·트리거·자동보강·재검증)는 observed. finding 은 verification 이
  LLM_PROPOSED/LLM_CONFIRMED 면 inferred, 그 외는 observed. 프록시로 받은 트래픽처럼 탐색 결정과 무관한
  증거는 빈 체인으로 돌아옴(오류 아님). UI는 `FindingPanel.tsx`의 `EvidenceViewer`에 "출처 보기" 토글을
  추가해 세로 체인으로 표시, observed/inferred 를 색+텍스트 라벨(관찰됨/LLM 추론) 둘 다로 구분.
  `tests/unit/test_evidence_provenance_api.py`(6개, 탐색/트리거/재검증 경로·finding 분류·빈 체인·미존재
  증거 각각 확인) 전체 통과.
- G5-b: `GET /api/assets`, `GET /api/assets/{id}`(`src/webapi/routers/global_views.py`) — 둘 다
  소프트 삭제된 실행은 집계에서 제외(`r.deleted_at IS NULL`). 프론트 `/assets`(목록+필터),
  `/assets/{id}`(상세+관계+실행 이력+finding). RunDetail 의 `GraphTab` 원형 레이아웃 렌더링을
  `components/AssetGraph.tsx`(`AssetGraphSvg`)로 뽑아 자산 상세의 1-hop 그래프와 공유(계획대로 재사용,
  `GraphTab` 자체의 동작은 바꾸지 않음). 사이드바 "작업" 그룹에 "자산" 추가.
  `tests/unit/test_global_assets_api.py`(4개) 전체 통과. 계획에 없던 테스트지만(G5-b 는 테스트 파일이
  명시되지 않았음) 검증 없이 완료로 보고하지 않기 위해 추가(CLAUDE.md §15).
- `npx tsc --noEmit`·`npm run build` 통과. 실제 실행에 수동으로 탐색(origin=llm) 체인·finding 을 만들어
  브라우저에서 "출처 보기" 렌더링을 확인(체인 끊김 없음, 라벨 중복 없음 — 첫 구현에서 요약과 rationale 이
  중복 표시되던 걸 요약 로직에서 rationale 을 빼 수정)하고 테스트용 실행은 소프트 삭제로 정리. `/assets`
  목록·상세의 자산(localhost)도 실제 데이터로 확인. 전체 백엔드 테스트 332 통과, 1건
  실패(`test_autonomous_run.py::test_explore_propose_bootstraps_without_prior_evidence`)는 이 세션
  이전부터 있던 인코딩 문제로 G5 와 무관 — 수정하지 않음(범위 밖).

### G6. 실행 간 비교(신규·지속·미재현) — P2, G1 의존

- `GET /api/compare?base=<run>&head=<run>` — 두 실행의 자산 company 가 다르면 422.
  `fingerprint` 로 묶어 분류:
  | 분류 | 조건 |
  |---|---|
  | 신규 | head 에만 있음 |
  | 지속 | 양쪽에 있음(중복 제외 행 기준) |
  | 미재현(조치 추정) | base 에만 있고, head 에 같은 locator 를 겨눈 **실제 증거**가 있으며 신호가 뜨지 않았거나 재검증 결과가 FIXED |
  | 이번 실행에서 미확인 | base 에만 있고, head 에 그 locator 를 겨눈 증거가 없음 |
  | 재발 | base 에서 REJECTED 가 아니라 FIXED 재검증 이력이 있었는데 head 에서 다시 관찰 |
- **"조치 완료"라고 단정하지 않는다** — 관찰되지 않음은 고쳐졌다는 증거가 아니다(`_resolve_retest` docstring 과
  같은 원칙, CLAUDE.md §15 "확인하지 않은 것을 확인했다고 하지 않음"). 그래서 "미재현(조치 추정)"과
  "미확인"을 반드시 분리한다.
- fingerprint 가 NULL 인 finding(과거 행, OTHER)은 "비교 불가" 묶음으로 따로 보여 주고 자동 분류하지 않는다.
- 프론트: `/runs/compare`(실행 2개 선택 → 분류별 표), 자산 상세(G5-b)에서 "이 자산의 실행 비교" 바로가기.
- 보고서 연계(선택, 후속): 재진단 보고서에 분류 표를 넣는 것은 회사 템플릿 확인 후 별도 결정.
- 테스트: `test_run_compare_api.py` — 분류 5종, 회사 불일치 거부, NULL fingerprint 처리.

**구현 완료(2026-11-14)** — 계획대로 마이그레이션 없음. `src/diagnostic_workbench/compare.py`(순수 분류
함수 `compare_runs()`, `run_companies()`) + `GET /api/compare?base=&head=`(`global_views.py`, 회사
불일치 시 422). fingerprint 가 `asset_id`를 포함해 계산되고(G1, `fingerprint.py`) 자산이 실행을 가로질러
공유되는 전역 행이라, 서로 다른 실행의 finding 을 fingerprint 값으로 직접 맞출 수 있었음(계획에 적지
않았던 세부 — 비교가 왜 가능한지의 전제).
- "미재현(조치 추정)" 판정은 계획 문구의 두 조건("head 증거 있음+신호 없음" 또는 "재검증 결과 FIXED")을
  **OR**로 구현 — 재검증은 `worker.create_retest()`가 항상 그 finding 이 속한 실행 안에서만 만들어
  (findings.py `/retest` 라우터가 `run["id"]`를 그대로 씀) head 실행과 무관하게 base 쪽에 독립적으로
  존재하는 신호이기 때문. `finding_review_history.reason`에 `"재검증 결과: FIXED — ..."` 문자열로만
  남고 별도 판정 컬럼이 없어 `LIKE` 매칭으로 찾음.
- "재발"은 지속(양쪽에 같은 fingerprint)인 쌍 중 base 가 REJECTED 가 아니면서 FIXED 재검증 이력이 있는
  경우만 지속에서 떼어 재분류 — base 가 REJECTED 인데 FIXED 이력이 있는 쌍은 스펙 문구 그대로 지속에 남김.
- `tests/unit/test_run_compare_api.py`(9개: 분류 5종 + REJECTED 예외 + NULL fingerprint + 회사 불일치)
  전체 통과.
- 프론트: `/runs/compare`(기준/대상 셀렉트 + 비교 버튼, `?base=&head=` 쿼리로 바로 결과 표시), 자산
  상세(G5-b)에 "이 자산의 실행 비교" 바로가기(가장 최근 실행 2개를 자동으로 base/head 에 넣음, 실행이
  2개 미만이면 숨김). `npx tsc --noEmit`·`npm run build` 통과. 실제 실행 2개에 분류 5종을 전부 만드는
  finding/증거를 넣어 브라우저에서 5개 구간(신규/지속/재발/미재현/미확인)과 자산 상세의 바로가기 링크가
  올바른 실행 쌍을 가리키는지 확인 후 테스트용 실행은 소프트 삭제로 정리. 전체 백엔드 테스트 341 통과,
  G5 때부터 있던 무관한 인코딩 테스트 실패 1건은 그대로(범위 밖).
- 보고서 연계는 계획대로 이번에 하지 않음(범위 밖, 후속 과제로 남김).

### G7. 보류 항목 (사유 기록)

| 항목 | 보류 사유 | 재검토 조건 |
|---|---|---|
| AI 진단 지식베이스 | 과거 사실이 Planner 입력에 섞이면 관찰/추론·현재/과거 구분이 흐려짐(§3, §9) | 출처 꼬리표("과거 실행 X 의 관찰") + finding 인용 금지를 Python 에서 강제하는 설계가 먼저 나올 때 |
| 보고서 WYSIWYG(브라우저 Word 편집) | docx 렌더링 비용 큼, G3 로 내용 편집 목적 대부분 충족 | 템플릿이 여러 회사로 늘어 서식 선택이 실제 병목이 될 때 |
| LLM 성능 센터(별도 메뉴) | 원천(`model_calls`)이 이미 있어 대시보드 카드로 충분. 판정 일치율은 G2 의 `finding_llm_votes` 이후에야 측정 가능 | G2 운영 데이터가 쌓인 뒤 대시보드에 모델별 지연·실패율·일치율 카드 추가 |
| 자율 탐색 하드 예산 | §5/§8-10 결정과 충돌 | 사용자가 정책을 바꿀 때만. 필요 시 기본 꺼짐 소프트 경고로만 |
| 명령 팔레트·저장된 검색·진단 템플릿 | 1~소수 사용자 로컬 도구에서 체감 효과 작음 | 사용 중 반복 불편이 실제로 보고될 때 |
| 메뉴 26개 재편 | 화면 수만 늘림. 현재 사이드바(B1)에 G5/G6 항목만 추가 | — |

### G8. 작업 순서

| 순서 | 작업 | 마이그레이션 | 선행 조건 |
|---|---|---|---|
| 0 | G-결정 D1~D7 전부 확정 — **완료(2026-11-13)** | — | — |
| 1 | G-S finding 심각도 제거 — **완료(2026-11-13)** | 0028 | 0 |
| 2 | G1 fingerprint·중복 제거 — **완료(2026-11-13)** | 0029 | 1(새 INSERT 경로에 severity 를 넣지 않도록) |
| 3 | G2 교차 검증 게이트 | 0030 | 2(upsert 경유) |
| 4 | G3 검토자 편집 | 0031 | 1 (2·3 과 병렬 가능, FindingPanel 충돌만 주의) |
| 5 | G4 실행 상세 분리 | — | 1 이후 권장(심각도 UI 제거가 같은 파일을 크게 건드림) |
| 6 | G5 출처 체인·전역 자산 | — | 4, 5 |
| 7 | G6 실행 비교 | — | 2 |

각 단계는 CLAUDE.md §16 형식(PASS/FAIL/NOT CHECKED/BLOCKED/PARTIAL)으로 보고하고, 이 섹션의 해당 항목에
"구현 완료(날짜)"와 실제로 바뀐 점(계획과 달라진 부분 포함)을 덧붙인다. 적용된 마이그레이션은 수정하지 않고
번호를 새로 추가한다(README §8).

---

## H. G 구현 점검 결과와 결함 수정 계획 (2026-11-17 작성, H1~H7 전부 구현 완료)

`ebca5bb` 기준으로 G-S~G6 구현을 계획서와 한 줄씩 대조하고, 실제 PostgreSQL 16 로 전체 테스트를 돌려 확인했다.
G 의 단계는 모두 구현됐고 결정 D1~D7 도 반영됐지만, **G1·G2·G6 이 막으려던 문제를 다시 만드는 결함**과,
점검 중 새로 드러난 **가드레일 위반(§8-9) 1건**이 있다. 아래 "재현"은 전부 실제로 실행해 확인한 것이다.

### H0. 점검 시 실행한 검증 (재현 가능하도록 기록)

| 항목 | 결과 | 비고 |
|---|---|---|
| Python 전체 테스트(`unittest discover`, PG16, `WORKBENCH_PG_DSN` 지정) | PASS — 359 실행·30 건너뜀 | 실패 3건은 환경 원인: 프록시 테스트 2건은 **테스트 클라이언트**가 셸의 `no_proxy`(localhost 포함) 때문에 진단 프록시를 건너뛰고 직접 연결한 것(H6 와는 별개 — 2026-11-17 H6 수정 중 정정), 1건은 frida MCP 미설치(H7) |
| 같은 테스트를 DB 없이 실행 | 138 실행·71 건너뜀·실패 0 | DB 테스트는 연결 실패 시 **조용히 건너뛴다** — 통과 개수만 보고하면 DB 미연결을 놓친다(H7) |
| `tsc --noEmit` | PASS | |
| `npm run lint` | FAIL — 오류 6 | H7 |
| `npm run build` | FAIL — 컴파일 성공 후 Next.js 보안 점검에서 중단 | `next@16.4.2` 가 GHSA-mfr8-8qww-v76h(moderate, 16.3.0~16.4.4) 해당. `use cache`/`unstable_cache` 미사용이라 실제 노출은 낮음(H7) |
| 건너뛴 30건 | NOT CHECKED | 회사 템플릿·가져온 체크리스트 없음 22, Ollama 없음 3, testssl 없음 1 등 |

### H-결함 요약

| ID | 심각도 | 영역 | 한 줄 요약 |
|---|---|---|---|
| H1 | 높음 | G1 | 원시 HTTP 요청·URL 인자에서 **실제 HTTP 매개변수 이름을 못 뽑아** 서로 다른 매개변수의 같은 취약점이 자동 병합되고, **원시 GET 요청은 위치 추출 자체가 실패**한다 |
| H2 | 높음 | G6 | 위치 해시에 취약점 분류가 없고 H1 을 물려받아, **상관없는 요청 하나로 "미재현(조치 추정)"** 이 된다. 분류 시 finding 상태(REJECTED)를 보지 않는다 |
| H3 | 중간 | G2 | 검증 모델이 **유효한 인용 없이 CONFIRMS** 해도 확정된다. 호출 실패가 ERROR 가 아니라 INSUFFICIENT 로 기록된다. 같은 모델 검사가 문자열 비교뿐이다 |
| H4 | 중간 | G3/D6 | "승인 후 편집됨" 경고가 텍스트 편집만 센다 — 승인 뒤 확정·기각·병합·재오픈·교차 검증 확정은 보고서를 바꾸는데 경고가 안 뜬다(계획서 자체의 빈틈) |
| H5 | **높음** | 가드레일 §8-9 | 진단 프록시(`proxy._fetch`)와 내장 `net.http_head` 가 **리다이렉트를 범위 재검사 없이 따라간다** — 범위 안 주소의 302 한 번으로 범위 밖 호스트에 요청이 나가고 그 응답이 증거로 저장된다 |
| H6 | 중간 | 가드레일 §8-8 | 같은 두 경로가 OS 의 `HTTP(S)_PROXY` 환경 변수를 **암묵적으로** 따른다 — 시스템 프록시가 설정된 PC 에서는 진단 트래픽이 의도치 않게 그 프록시를 경유한다 |
| H7 | 낮음 | 품질 | Next.js 보안 패치, lint 오류 6, 환경 의존 테스트, 건너뜀 개수 미보고 |

### H1. Fingerprint 매개변수 추출 결함 (G1) — 높음 — **구현 완료(2026-11-17)**

**증상**
- `fingerprint.locate()` 의 `params` 는 `signals.injection_params()` 가 돌려주는 **도구 인자 키 이름**이다. Burp
  `send_http1_request` 는 원시 요청 전체를 `content` 하나에 담으므로 `id` 의 SQLi 와 `name` 의 SQLi 가 둘 다
  `params: ["content"]` → **같은 fingerprint → 자동 병합**된다. Playwright `browser_navigate` 의 `url` 도 같다
  (`params: ["url"]`, 쿼리는 `strip_query` 로 버려짐).
- 원시 요청 탐지를 `signals._raw_http_request()` 에 맡기는데, 그 함수가 쓰는 `signals._METHOD_LINE` 은 CSRF 판정용이라
  `POST|PUT|DELETE|PATCH` 만 인식한다. **원시 GET 요청은 위치를 못 뽑아 fingerprint 가 NULL** — 중복 제거가 전혀 안 된다.
- D1("잘못 합치느니 중복을 감수")과 정반대 동작이 주력 도구 경로에서 일어난다.
- 테스트가 못 잡은 이유: `test_different_params_makes_different_finding` 은 이름과 달리 **경로**(`/user/1` vs
  `/user/2`)만 비교한다. 원시 GET 테스트는 없다. `test_from_raw_http_request` 주석은 이 동작을 의도로 기록했다.

**재현(2026-11-17 실행)**
```
body id    loc={'method':'POST','path':'/item','params':['content']} fp=10d61d6f
body name  loc={'method':'POST','path':'/item','params':['content']} fp=10d61d6f   ← 같은 fp
url id     loc={'method':'GET','path':'/item','params':['url']}     fp=5b6836f3
url name   loc={'method':'GET','path':'/item','params':['url']}     fp=5b6836f3   ← 같은 fp
raw GET    classify=SQLI  raw_req found: False  compute: (None, None, {})          ← 위치 없음
```

**수정**
- `fingerprint.py` 에 자체 요청 파서 추가(DB·LLM 의존 없는 순수 함수 유지):
  - 원시 요청 탐지는 fingerprint 의 `_METHOD_LINE`(GET/HEAD/OPTIONS 포함)으로 `signals._flatten_strings(args)` 를
    직접 훑는다. `signals._raw_http_request` 는 CSRF 전용으로 그대로 둔다(동작 변경 금지).
  - `http_param_names(raw_or_url) -> list[str]`: 요청 줄의 쿼리, 본문(`application/x-www-form-urlencoded`,
    `application/json` 최상위·중첩 키를 `a.b` 경로로, `multipart/form-data` 의 `name=`)에서 **값에 주입 패턴이 걸리는
    HTTP 매개변수 이름**만 뽑는다. 값은 `urllib.parse.unquote_plus` 후 검사(퍼센트 인코딩된 페이로드 대응).
    경로 세그먼트·헤더·쿠키에 페이로드가 있으면 `path:<n>`, `header:<name>`, `cookie:<name>` 으로 표기.
  - URL 인자(`url` 류 키)는 쿼리를 파싱해 같은 규칙으로 이름을 뽑는다.
  - 구조화 인자(`{"params": {"id": ...}}` 처럼 이미 이름이 있는 dict)는 지금처럼 키 이름을 쓴다.
  - 어느 방법으로도 HTTP 매개변수를 특정하지 못하면 **fingerprint 를 만들지 않는다**(locator_hash 만 남김) —
    "모르면 합치지 않는다" 원칙을 매개변수 수준까지 적용.
- **알고리즘 버전**: 기존 행의 fingerprint 는 옛 규칙으로 계산돼 새 행과 섞이면 안 된다.
  - 마이그레이션 `0032_fingerprint_v2.sql`: `findings.fingerprint_v smallint NOT NULL DEFAULT 1`. 새 계산은 `2`.
    부분 UNIQUE 인덱스 `findings_run_fingerprint_live` 를 `(run_id, fingerprint_v, fingerprint)` 로 교체.
  - `upsert_exploration_finding` 과 G6 비교는 **같은 버전끼리만** 맞춘다. 버전이 다르면 G6 에서 "비교 불가".
  - 기존 행 재계산은 자동으로 하지 않는다(옛 규칙으로 이미 합쳐진 finding 은 증거를 기계적으로 다시 나눌 수 없음).
    대신 CLI `finding refingerprint <run> --dry-run` 으로 "v2 로 다시 계산하면 둘 이상으로 갈라질 finding" 목록을
    보여 주고, 사람이 수동 해제·병합으로 정리한다. `--apply` 는 갈라지지 않는 행만 v2 로 갱신.
- 원시 요청이 퍼센트 인코딩돼 있을 때 `signals.classify_payload` 가 SQLI 를 못 알아보는 경우가 있다(재현:
  `id=1'%20OR%20'1'='1` → None). 이번 범위에서는 **기록만** 하고 고치지 않는다 — 신호 판정 변경은 RULE_CONFIRMED
  범위를 바꾸므로 별도 결정 필요(H-결정 HD1).

**테스트**: `test_finding_fingerprint.py` — Burp `content` 형식(GET 쿼리·POST form·POST JSON·multipart)과 Playwright
`url` 형식에서 매개변수별로 fp 가 달라지는지, 퍼센트 인코딩 값, 원시 GET 인식, 매개변수 특정 실패 시 fp None.
`test_finding_dedup_db.py` 의 `test_different_params_makes_different_finding` 을 실제 매개변수 차이로 고치고,
경로 차이 테스트는 이름을 바꿔 남긴다. 버전 1/2 행이 서로 병합되지 않는지 DB 테스트 추가.

**구현 결과(2026-11-17)**
- `fingerprint.py` v2(`FINGERPRINT_VERSION = 2`): 자체 `_METHOD_LINE`(GET/HEAD/OPTIONS 포함)으로 원시 요청을 찾고,
  요청 줄 쿼리·form 본문·JSON 키 경로(`a.b`)·multipart `name`·이름 없는 본문(`body`)·경로 세그먼트(`path:<n>`)·
  헤더(`header:<이름>`)·쿠키(`cookie:<이름>`) 중 값(원문 + `unquote_plus` 1회)에 주입 패턴이 걸리는 이름만 뽑는다.
  URL 인자는 쿼리·경로 세그먼트, 구조화 dict 인자는 키 이름(원시 요청·URL 문자열 자체는 제외).
- 매개변수를 특정하지 못하면 fingerprint None(locator_hash 만) — 단 CSRF 는 요청 구조 판정이라 메서드·경로만으로 만든다.
  해시 입력에 `v2|` 접두를 넣어 v1 값과 절대 겹치지 않게 했다.
- 같은 매개변수면 도구가 달라도 같은 지점: Burp 원시 GET `?id=` 와 Playwright `url` 의 `?id=` 가 같은 fingerprint.
- 마이그레이션 `0032_fingerprint_v2.sql`: `findings.fingerprint_v`(기존 행 1), 부분 UNIQUE 인덱스를
  `(run_id, fingerprint_v, fingerprint)` 로 교체. `upsert_exploration_finding` 은 v2 행끼리만 병합.
- `worker.refingerprint_run()` + CLI `finding refingerprint <run> [--apply]`(HD2): v1 행을 updatable / split /
  conflict / unresolved 로 분류. `--apply` 는 updatable 만 갱신하고 `finding_refingerprinted` 감사 이벤트를 남긴다.
- 쓰지 않게 된 `signals.injection_params()`(G1 v1 전용) 삭제.
- 테스트: `test_finding_fingerprint.py` 18건(위 형식 전부, 도구 간 동일성, 매개변수 미특정, CSRF),
  `test_finding_dedup_db.py` 에 경로 차이·매개변수 차이(실제 Burp form 형식)·v1/v2 비병합·refingerprint 분류 4건.
  `test_run_compare_api.py` 픽스처는 페이로드 없는 URL 을 써서 v2 에서 전부 "비교 불가"가 됐으므로 실제 주입
  매개변수(`?q=`)를 넣도록 수정(비교 로직 자체는 H2).
- 미검증: 실제 Burp/Playwright 가 남긴 증거 인자 형식이 위 픽스처와 같은지(NOT CHECKED — 로컬 MCP 없음).
  `content` 외 다른 Burp 도구 인자 형식(HTTP/2 요청 등).

### H2. 실행 비교 오분류 (G6) — 높음 — **구현 완료(2026-11-17)**

**증상**
- `compare._head_hit_same_locator()` 는 head 실행 증거의 `locator_hash` 만 맞춰 본다. `locator_hash` 에는
  **취약점 분류가 없다**(D2 용도로 설계됨). H1 까지 겹쳐, base 의 `/item` `id` SQLi 가 head 에서 `/item` `q` 에
  XSS 페이로드 하나 보낸 것만으로 "미재현(조치 추정)" 이 된다.
- `compare_runs()` 는 finding **상태를 보지 않는다** — base 에서 REJECTED(오탐) 된 것이 "지속", head 에서 REJECTED 된
  것이 "신규"로 셈해진다.
- "관찰되지 않음 ≠ 고쳐짐"(CLAUDE.md §3/§15) 이 G6 의 핵심 원칙인데 이 경로로 깨진다.

**재현(2026-11-17 실행)**: `base SQLi(id) locator_hash == head XSS(q) locator_hash: True`

**수정**(`src/diagnostic_workbench/compare.py`)
- "같은 지점을 다시 때렸다" 판정을 `fingerprint`(분류 포함, H1 의 v2)로 바꾼다: head 증거마다
  `signals.classify_payload(args)` 로 분류를 구하고 `fingerprint.compute(asset, 그 분류, args)` 가 base finding 의
  fingerprint 와 같을 때만 "다시 때림". 버전이 다르면 판단하지 않는다(→ 미확인).
- 추가로 그 증거에 대해 신호 판정이 실제로 수행됐고(`audit_events.event='exploration_signal_checked'` 의
  `matched=false`) 실행이 성공했을 때만 "미재현(조치 추정)". 판정 기록이 없으면 "미확인".
- 상태 처리: 비교 대상은 `duplicate_of IS NULL AND status <> 'REJECTED'`. REJECTED 는 새 묶음 `rejected`
  (base·head 각각, 사유 포함)로 따로 보여 주고 신규/지속/재발 집계에서 뺀다. 화면(`runs/compare/page.tsx`)에
  묶음 하나 추가.
- 성능: 지금은 base finding 마다 head 증거 전체를 다시 계산한다(O(n·m)). head 증거를 한 번만 훑어
  `{fingerprint: evidence_id}` 사전을 만든 뒤 조회.

**테스트**: `test_run_compare_api.py` — 같은 경로·다른 매개변수, 같은 위치·다른 분류는 "미확인", 신호 판정 기록이
없는 증거는 "미확인", base REJECTED 가 지속으로 안 잡히는지, head REJECTED 가 신규로 안 잡히는지.

**구현 결과(2026-11-17)**
- `compare.py` 재작성: "다시 시험됨" = head 의 `exploration_signal_checked`(matched=false) → `exploration_anchors`(fact→증거)
  → 증거 원 인자 + **판정한 분류**로 v2 fingerprint 재계산 → base fingerprint 와 일치. 신호 판정 기록이 없는 증거,
  다른 분류·다른 매개변수 요청은 "미확인". head 증거를 한 번만 훑어 집합으로 만든다(O(n·m) 제거).
- 비교 대상: `duplicate_of IS NULL AND status <> 'REJECTED'` 이고 `fingerprint_v = 2`. REJECTED 는 `rejected: {base, head}`
  묶음으로 분리. v1·fingerprint 없음은 "비교 불가".
- head 에서 같은 지점이 다시 잡혔지만 기각된 경우 base 는 "미확인"(고쳐졌다는 증거가 아님).
- `재발` 판정에서 "base 가 REJECTED 가 아니어야" 조건은 REJECTED 가 집계에서 빠지면서 자연히 충족 — 기존
  `test_recurred_not_applied_when_base_rejected` 는 새 규칙(기각은 rejected 묶음)으로 바꿔 `test_rejected_findings_are_set_aside_not_counted`.
- 웹: `RunCompareResult.rejected` 타입, `/runs/compare` 에 "기각됨" 묶음과 설명 문구 갱신.
- 테스트: `test_run_compare_api.py` 13건(신규 5: 다른 분류·다른 매개변수는 미확인, 판정 기록 없는 증거는 미확인,
  head 기각은 조치 추정 아님, 기각은 별도 묶음, v1 은 비교 불가). **고치기 전 compare.py 로 돌리면 신규 5건이
  실패(4 FAIL·1 ERROR)하고 고친 뒤 전부 통과함을 확인.**
- 미검증: `/runs/compare` 화면 렌더링(NOT CHECKED — 타입 검사만 통과).

### H3. 교차 검증 게이트 구멍 (G2) — 중간 — **구현 완료(2026-11-17)**

**증상**
- `explore.verify_llm_finding()` 은 검증 모델이 지어낸 증거 id 를 걸러내지만(`cited`) **verdict 는 CONFIRMS 그대로**
  돌려준다 → `_cross_check_llm_finding()` 이 그대로 확정. 계획서 G2 는 "부분집합이 아니면 INSUFFICIENT"였다.
  `test_forged_citation_outside_provided_evidence_is_dropped` 는 걸러진 id 만 확인하고 확정 여부는 보지 않는다.
- `LLMError` 를 `INSUFFICIENT` 로 기록한다 — `finding_llm_votes.verdict` 에 `ERROR` 값이 있는데 쓰이지 않아,
  나중에 모델별 일치율에서 "호출 실패"와 "판단 불가"를 구분할 수 없다.
- 같은 모델 검사(`runs.create_run`)가 설정 문자열만 비교한다 — 프로파일 이름과 `ollama:<모델>` 처럼 표기만 다르고
  실제 모델이 같으면 통과한다. 제안 모델이 비어 기본 모델을 쓰는 경우도 못 막는다.
- `worker.promote_llm_proposed()` 가 현재 상태를 확인하지 않고 덮어쓴다(행 잠금 없음).

**수정**
- `verify_llm_finding`: `verdict == "CONFIRMS" and not cited` → `INSUFFICIENT`, rationale 앞에 "유효한 증거 인용 없음"
  을 붙인다. `LLMError` → `verdict="ERROR"` 로 반환하고 `_cross_check_llm_finding` 은 ERROR 를 INSUFFICIENT 와 같이
  NEEDS_REVIEW 로 남긴다(표에는 ERROR 로 기록).
- `runs.create_run`: 두 spec 을 실제 모델 이름으로 해석(프로파일 → 모델, 빈 값 → 기본 모델)한 뒤 비교. 해석에
  실패하면 거부(§8-4 "불명확 시 거부").
- `promote_llm_proposed`: `SELECT ... FOR UPDATE` 로 `verification='LLM_PROPOSED' AND status='NEEDS_REVIEW'` 인
  경우에만 확정, 아니면 이력만 남기고 상태 유지.

**테스트**: `test_llm_cross_check.py` — 위조 인용 CONFIRMS 가 NEEDS_REVIEW 로 남는지, 호출 실패 시 표에 ERROR,
프로파일 이름과 모델 spec 이 같은 모델이면 422, 사람이 먼저 기각한 finding 이 교차 검증으로 확정되지 않는지.

**구현 결과(2026-11-17)**
- `explore.verify_llm_finding`: CONFIRMS + 유효 인용 0건 → INSUFFICIENT(사유 앞에 "유효한 증거 인용 없음"), `LLMError` →
  `ERROR`(표에 그대로 기록, 상태는 NEEDS_REVIEW 유지).
- `worker.promote_llm_proposed`: 행 잠금 후 `LLM_PROPOSED/NEEDS_REVIEW` 일 때만 확정하고 `True` 반환. 이미 바뀌었으면
  이력만 남기고 `False` — 호출자는 `True` 일 때만 확정 알림.
- `runs._resolved_model` / `_same_model_or_unclear`: spec(빈 값=실행 기본, `ollama:<모델>`, 프로파일 이름)을 실제
  (종류, 모델)로 해석해 비교. Ollama `:latest` 유무는 같게 본다. 종류가 다르면 다른 모델, 같은 종류인데 한쪽 모델
  이름을 모르면(예: claude_cli 기본) 같다고 보고 거부(§8-4). 계획서의 "해석 실패 시 거부"를 이 규칙으로 구체화.
- 테스트(`test_llm_cross_check.py`): 위조 인용 CONFIRMS 가 확정·알림되지 않음, 호출 실패는 ERROR, 사람 기각 뒤 동의가
  와도 REJECTED 유지, 해석 규칙(기본 모델 vs 같은 `ollama:` spec, `:latest`, 같은 모델 프로파일, 다른 모델, 다른 종류,
  같은 종류·이름 모름) — Ollama 없이 실행. 기존 `create_run` 거부 테스트는 Ollama 필요로 여전히 건너뜀.

### H4. 승인 후 변경 경고 범위 (G3/D6) — 중간 — **구현 완료(2026-11-17)**

**증상**: `GET /runs/{run}/report` 의 `stale` 은 `finding_revisions`(제목·근거·대응방안 편집)만 센다
(`webapi/routers/runs.py` `list_reports`). 승인 뒤 일어나는 다음 변경은 보고서 내용을 바꾸는데 경고가 안 뜬다:
사람의 확정·기각, 수동 병합/해제(`finding_review_history` 에 기록됨), D3 재오픈, 교차 검증 확정, 새 finding 생성.
G 계획서가 범위를 좁게 잡은 탓이다.

**수정**: 승인 시각 이후의 (a) `finding_revisions`, (b) `finding_review_history`, (c) 그 실행의 새 `findings` 행
(`created_at` 기준) 을 합산해 `edited_after_approval` 로 돌려준다. 응답에 종류별 건수(`text_edits`, `status_changes`,
`new_findings`)도 같이 넣어 화면 배지 문구를 구체화("승인 이후 판정 변경 3건·새 발견 1건 — 재생성 필요").

**테스트**: `test_report_api.py` — 승인 뒤 상태 변경만 있어도, 병합만 있어도, 새 finding 만 생겨도 stale.

**구현 결과(2026-11-17)**
- `reporting.changes_since(conn, run_id, since)` → `{text_edits, history_changes, new_findings, total}`. `history_changes`
  는 `finding_review_history` 전부(확정·기각·병합/해제·재오픈·교차 검증 확정·재관찰) — 상태가 같은 기록도 증거·이력을
  바꾸므로 센다.
- `GET /runs/{run}/report`: `stale = total > 0`, `edited_after_approval = total`, `changes_after_approval` 추가(기존 필드 유지).
  화면 배지: "⚠ 승인 이후 변경 N건 (편집 a · 판정·이력 b · 새 발견 c) — 재생성 필요".
- 테스트: 템플릿 없이 도는 `test_changes_since_counts_status_merge_and_new_findings` 추가(승인 전 변경 0, 승인 뒤 기각 1,
  새 finding 1). **기존 D6 테스트는 회사 템플릿이 있어야 돌아 이 환경에서는 건너뜀(NOT CHECKED)** — 보스 PC 에서 확인 필요.
- 참고: PostgreSQL `now()` 는 트랜잭션 시작 시각이라, 같은 트랜잭션 안에서 승인 시각을 읽고 상태를 바꾸면 집계에서
  빠진다. 실제로는 승인과 이후 변경이 별도 요청이라 문제없고, 테스트도 트랜잭션을 나눴다.

### H5. 리다이렉트 범위 재검사 누락 (§8-9) — 높음 — **구현 완료(2026-11-17)**

**증상**: `proxy._fetch()`(`proxy.py:43-50`)와 `audit/adapters/net_tools.py` `http_head` 가
`urllib.request.urlopen` 기본 opener 를 쓴다 → 3xx 를 **자동으로 따라가고, 따라간 목적지는 정책 계층을 거치지
않는다**. 정책 검사(`policy.decide`)는 첫 URL 에만 적용된다. CLAUDE.md §8-9 "리다이렉트/최종 목적지 재검증" 위반.

**재현(2026-11-17 실행)**: 범위 안으로 둔 `127.0.0.1` 이 `302 → http://127.0.0.2:<port>/secret` 을 돌려주면
`_fetch` 가 그대로 따라가 `status 200`, 본문 `OUT-OF-SCOPE-CONTENT`, 범위 밖 서버 접근 기록 `['/secret']`.

**수정**
- 두 경로 모두 리다이렉트를 **자동으로 따라가지 않는** 전용 opener 를 쓴다(`HTTPRedirectHandler` 를 무력화한
  하위 클래스). 프록시는 3xx 응답을 그대로 클라이언트(Burp/Playwright 등)에 돌려준다 — 클라이언트가 Location 을
  따라가면 그 요청이 다시 프록시를 지나며 **범위 검사를 새로 받는다**(이게 올바른 재검증 지점).
- `net.http_head` 는 3xx 의 `Location` 을 결과에 기록만 하고 따라가지 않는다. 따라가야 한다면 LLM 이 새 작업으로
  제안해 정책을 다시 통과하게 한다.
- 감사 로그: 3xx 를 받으면 `redirect_not_followed {from, location, in_scope: <정책 판정 결과>}` 를 남긴다(판정만 하고
  실행은 안 함 — 운영자가 범위 밖 유도를 볼 수 있게).
- 다른 경로 점검: MCP 도구(Playwright 브라우저 등)의 리다이렉트는 도구 내부에서 일어나 정책 계층이 못 본다 —
  이미 `config/mcp_servers.json` 의 Playwright 설명에 `--allowed-origins` 권고가 있다. 이번 수정 범위 밖이지만 G7 보류표에 "브라우저
  내부 리다이렉트는 `--allowed-origins` 필수화 검토"로 추가.

**테스트**: 신규 `tests/unit/test_redirect_scope.py` — 위 재현을 그대로 테스트로(프록시·http_head 둘 다):
범위 밖 서버에 요청이 0건이고, 3xx 가 그대로 돌아오며, 감사 이벤트가 남는지.

### H6. 환경 프록시 암묵 사용 (§8-8) — 중간 — **구현 완료(2026-11-17)**

**증상**: 같은 두 경로가 기본 opener 를 써서 `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` 환경 변수를 그대로 따른다.
시스템 프록시가 설정된 PC 에서는 진단 대상 트래픽이 그 프록시를 거쳐 나간다(목적지 DNS 해석도 프록시가 함).
재현(2026-11-17): `HTTP_PROXY=http://127.0.0.1:9`, `no_proxy` 없음 상태에서 고치기 전의 `urlopen` 이 로컬 대상에 직접
가지 않고 그 프록시로 연결을 시도해 실패. (처음 작성 때 "점검 중 테스트 2건이 이 때문에 실패"라고 적었으나, 실제
원인은 테스트 클라이언트의 `no_proxy` 우회였다 — H0 정정.)

**수정**: H5 의 전용 opener 를 `ProxyHandler({})` 로 만들어 환경 프록시를 끈다. 업스트림 프록시가 정말 필요하면
`config/workbench.json` 에 `upstream_proxy` 를 **명시적으로** 두고(기본 없음), 쓰일 때 `doctor` 와 실행 시작 감사
이벤트에 표시한다. `notify.py` 웹훅은 진단 트래픽이 아니므로 대상에서 제외(환경 프록시 유지).

**테스트**: `HTTPS_PROXY` 를 엉뚱한 주소로 설정한 상태에서 `test_proxy.py` 가 통과하는지(현재는 실패).

**구현 결과(2026-11-17)**
- 신규 `src/audit/safe_http.py`: `opener(upstream_proxy=None, ssl_context=None)` — `_NoRedirect`(3xx 를 HTTPError 로 그대로) +
  `ProxyHandler({})`(환경 변수 프록시 끔). 두 경로(H5·H6)가 같은 opener 를 쓴다.
- `proxy.py`: `_fetch` 가 `safe_http.opener(cfg.upstream_proxy, UPSTREAM_SSL_CONTEXT)` 사용, 3xx 는 클라이언트에 그대로
  반환(HD3). `_note_redirect` 가 감사 이벤트 `redirect_not_followed {method, from, location, in_scope}` 기록(판정만).
  `serve()` 는 업스트림 프록시가 설정된 경우 `proxy_upstream_configured` 감사 이벤트를 남긴다.
  `UPSTREAM_SSL_CONTEXT`(기본 None = 시스템 신뢰 저장소로 검증)는 테스트가 자체 CA 를 신뢰시킬 때만 바꾼다 — 전역
  `install_opener()` 가 더는 프록시에 영향을 주지 않기 때문.
- `audit/adapters/net_tools.py` `net.http_head`: 같은 opener, 3xx 면 결과 JSON 에 `redirect_not_followed`(절대 URL) 기록.
- `config.py`: `workbench.json` 의 `upstream_proxy`(스키마 `^https?://host[:port]/?$`) → `Config.upstream_proxy`.
  `doctor` 에 "진단 프록시 업스트림" 행 추가. `net.http_head` 는 업스트림 프록시를 쓰지 않는다(항상 직접 연결).
- 테스트: 신규 `tests/unit/test_redirect_scope.py` 6건(opener 단위 3, 실제 프록시+DB 3 — 302 반환·범위 밖 서버 접근 0·
  감사 이벤트 in_scope=false, 클라이언트가 Location 을 따라가면 프록시가 403, 환경 프록시 무시). `test_proxy.py` 는
  클라이언트 `no_proxy` 우회 방지(setUp 에서 비움)와 `UPSTREAM_SSL_CONTEXT` 설정으로 수정 — 셸 프록시 환경 변수가
  있는 상태에서도 통과.
- 검증: 전체 365 실행·30 건너뜀·실패 1(frida MCP 미설치 환경 의존, H7). macOS 는 127.0.0.2 바인딩이 기본으로 안 되므로
  "범위 밖 호스트"는 같은 서버를 `127.0.0.1` 이름으로 가리켜 만든다(범위 검사는 호스트 문자열 기준).
- 미검증: 실제 Burp/Playwright 클라이언트가 3xx 를 받아 Location 을 프록시로 재요청하는 흐름(NOT CHECKED — 로컬
  MCP 없음). Windows 실 PC 실행(NOT CHECKED).

### H7. 품질 정리 — 낮음 — **구현 완료(2026-11-17)**

- `web/package.json` `next` 16.4.2 → **16.4.6 이상**(GHSA-mfr8-8qww-v76h). `npm run build` 가 통과하는지 확인.
- lint 오류 6건: `commands/page.tsx:58`, `runs/compare/page.tsx:69`(G6 신규), `settings/AgentsSection.tsx:89`
  (react-hooks/set-state-in-effect), `settings/AgentsSection.tsx:650` 두 건(react/no-unescaped-entities),
  `settings/page.tsx:346`. 경고 10건은 이번 범위 밖.
- `test_autonomous_run.test_explore_propose_bootstraps_without_prior_evidence` 가 frida MCP 설치 여부에 의존 —
  가짜 LLM 이 제안하는 도구를 내장 도구(`net.http_head` 등)로 바꾸거나, 도구가 없으면 SkipTest.
- 결과 보고 규칙: 테스트 결과는 "실행/통과/건너뜀" 세 숫자를 함께 적는다(DB 미연결 시 DB 테스트가 조용히
  건너뛰므로). `tests/unit/__init__.py` 가 격리 스키마를 못 만들면 stderr 에 한 줄 경고를 내게 한다.

**구현 결과(2026-11-17)**
- `next`·`eslint-config-next` 16.4.2 → **16.4.6**(`npm audit --omit=dev` 0건). `npm run build` 통과(16 페이지).
- lint 오류 6 → 0(경고 10 은 기존과 같은 수, 범위 밖): `commands`·`AgentsSection` 은 효과 대신 렌더 중 상태 조정
  (React "props 변화에 맞춰 state 조정" 패턴), `runs/compare`·`settings` 는 효과 안에서 `.then` 콜백에서만 상태 변경,
  `AgentsSection` 따옴표는 `&quot;`. 화면 동작 변경 없음(목록 필터 변경 시 첫 페이지 이동은 이전엔 요청 2번, 이제 1번).
- `test_autonomous_run` 부트스트랩 테스트는 frida MCP 대신 내장 `net.dns_resolve` 로 — 설치 환경과 무관하게 통과.
- `tests/unit/__init__.py`: 격리 스키마를 못 만들면 stderr 에 "[tests] … DB 테스트는 건너뜀으로 끝납니다" 한 줄 경고.
- **H 전체 최종 검증**: Python 383 실행·실패 0·건너뜀 30(회사 템플릿·가져온 체크리스트 22, Ollama 3, testssl 1 등 환경
  전제), `tsc` 통과, lint 오류 0, `npm run build` 통과. 이 샌드박스의 프록시 환경 변수가 그대로 있는 상태에서 통과.
- 미검증(NOT CHECKED): 화면 렌더링(`/runs/compare` 기각 묶음, 보고서 탭 배지, 설정 화면) — 타입 검사·빌드만 통과.
  Windows 실 PC 실행. 실제 Burp/Playwright MCP 연동 흐름.

### H-결정. 구현 전 사용자 확인 필요

| ID | 질문 | 제안 기본값 |
|---|---|---|
| HD1 | 퍼센트 인코딩된 페이로드를 `signals.classify_payload` 가 알아보게 할지(RULE_CONFIRMED 범위가 넓어짐) | 이번엔 하지 않고 H1 만 진행. 신호 변경은 별도 단계에서 오탐 테스트와 함께 |
| HD2 | H1 이후 옛 규칙(v1)으로 합쳐진 finding 정리 방식 | 자동 재계산 안 함. `refingerprint --dry-run` 목록을 보고 사람이 정리 |
| HD3 | H5 에서 프록시가 3xx 를 클라이언트에 그대로 돌려주는 방식(클라이언트가 다시 프록시로 요청 → 재검사) | 채택. 프록시가 대신 따라가 주는 방식은 정책 경로가 둘이 되므로 안 함(§8-1) |

### H8. 작업 순서

| 순서 | 작업 | 마이그레이션 | 이유 |
|---|---|---|---|
| 1 | H5 + H6 (같은 opener 로 함께) | — | 가드레일 위반이 가장 먼저 |
| 2 | H1 | 0032 | H2 의 전제 |
| 3 | H2 | — | H1 의 v2 fingerprint 사용 |
| 4 | H3 | — | 독립 |
| 5 | H4 | — | 독립 |
| 6 | H7 | — | 언제든(빌드 통과는 배포 전 필수) |

HD1~HD3 은 2026-11-17 사용자가 "작업 시작"으로 진행을 지시해 **제안 기본값으로 확정**한다(HD1: 신호 변경 안 함,
HD2: 자동 재계산 안 함·dry-run 목록 제공, HD3: 3xx 를 클라이언트로 그대로 반환).

---

## I. 레퍼런스(artex-global)·상용 AI 진단 도구 조사와 기능 후보 (2026-11-17 작성, 미착수)

H 를 끝낸 뒤 고를 다음 작업 후보다. **이 섹션은 조사 기록이며 구현 결정이 아니다** — 항목마다 착수 전에 G/H 처럼
결정 표를 따로 만든다.

### I0. 조사 범위와 확인 수준

| 대상 | 방법 | 확인 수준 |
|---|---|---|
| `github.com/jiwoochris/artex-global` (`133f3cf`, 2026-11-10) | 저장소를 받아 README·CHANGELOG·API 라우트 목록·`agent/`·`server/`·`sidequestion/` 의 파일 머리 주석 확인 | 기능 존재와 책임은 확인. **각 기능의 내부 동작 세부는 미확인**(코드 본문 대부분 미열람) |
| XBOW, Horizon3 NodeZero, Burp Suite(Burp AI·Burp AT), PlexTrac, PentAGI, Shannon(Keygraph), Strix, Escape, RunSybil | 공식 문서·제품 페이지·저장소 README 웹 조사 | 공개 문서상 기능만. 실제 제품 사용 검증 없음 |
| 로컬 artex(`C:\Users\Owner\Documents\Work\artex`) | 사용자 PC 미연결로 **미확인** | 기존 E/F 섹션 기록만 참고 |

**주의(법률 자문 아님)**
- artex-global 과 Shannon Lite 는 **AGPL-3.0**. 코드(화면 JSX 포함)를 그대로 옮기면 공개 저장소인 이 프로젝트에도 AGPL 의무가
  생길 수 있다. CLAUDE.md §4-1 "구조 비교, 코드 이식 아님" 을 계속 지키고, F 섹션의 "코드~UI 완전 동일" 은 "레이아웃
  참고·코드는 재구현" 의미로 읽는다.
- artex-global README 최상단에, 2026-10 국내 언론이 원본 ARTEX 가 국내 금융기관 개인정보 유출 공격에 쓰인 정황을 조사
  당국이 포착했다고 보도했고 수사가 진행 중이라는 경고가 있다(README 기재 내용, 별도 확인 안 함). 이 프로젝트가 공개
  저장소에서 레퍼런스로 명시하는 대상이라 평판 측면에서 알아 둘 것.

### I1. 추가 후보

| 우선 | 기능 | 근거(조사) | 현재 상태 | 비고 |
|---|---|---|---|---|
| P1 | **인증 세션 관리**(테스트 계정 보관, 로그인 절차 녹화·재생, TOTP) | Shannon: 2FA/TOTP·SSO 로그인을 사람 개입 없이 처리. Burp AI: 인증 설정 자동화(녹화 로그인) | 계정 보관 기능 없음. LLM 이 `question` 으로 운영자에게 물어보는 경로뿐 | 비밀값은 DB 평문 금지 — 환경 변수 이름 참조(`env_from`, E 섹션 MCP 패턴) 재사용 |
| P1 | **다중 계정 권한 테스트**(IDOR/BOLA, 테넌트 격리, 권한 상승) | Escape: 인증 요청을 다른 사용자 컨텍스트로 재전송·객체 ID 열거로 BOLA/테넌트 격리/권한 상승 탐지. Shannon·Strix 도 Authz 범주 보유 | `signals.SIGNALS` 에 권한 분류 없음 | 인증 세션 관리가 전제. 판정은 "A 계정 응답과 B 계정 응답 비교"라는 결정론적 신호로 설계 가능 |
| P1 | **PoC 재현 패키지 내보내기**(원시 요청·curl·재현 절차·응답 발췌) | Shannon: 보고서에 복사·붙여넣기 PoC 만. artex: `finding_traffic_export` | 증거는 있으나 묶어서 내보내는 기능 없음 | 작은 작업. G5 출처 체인 API 재사용 |
| P2 | **커버리지 그래프 화면**(자산별 테스트함/대기/미시도) | artex `GET /api/tasks/{id}/coverage`, `coverage-graph` | `reporting.coverage()` 표만 있음 | CLAUDE.md §10 "실행하지 않은 영역"의 화면 버전 |
| P2 | **작업별 운영 제약**(문장형 allow/deny) | artex `task_constraints` 를 planner/worker 시스템 프롬프트 최상단에 주입 | 범위·인터셉트 규칙만 | **프롬프트 지시일 뿐 정책 강제가 아님**을 화면에 명시(§8 "프롬프트 규칙만으로 통제 완료로 보지 않음") |
| P2 | **외부 콜백(OOB) 수신기** | 블라인드 SSRF/XXE/명령 주입 확정에 필요(Burp Collaborator 계열) | 없음. `verify_ssrf` 는 응답 본문만 봄 | 로컬 원칙상 자체 호스팅 수신기. 새 결정론적 신호(콜백 수신 = 확정) |
| P3 | **소스·패치 diff 기반 화이트박스 모드** | Shannon: 소스 분석으로 공격 벡터 도출 → 실제 익스플로잇 → 코드 위치까지 추적 | Ghidra/JADX MCP(바이너리)만 | 공개·패치된 CVE 의 1-day 연구 흐름(패치 diff → 공격 지점)과 직결 |
| P3 | 실행 아카이브 패키지(결과·증거·감사 로그 묶음 내보내기/가져오기) | artex `task_archive_package` | 없음 | 증거 SHA-256 포함한 무결성 매니페스트 |
| P3 | 인가된 진단 트래픽 식별 헤더(설정형, 기본 꺼짐) | 방어 측이 진단 트래픽을 실제 공격과 구분(디컨플릭션). artex 탐지 규칙도 도구 고유 흔적을 기준으로 함 | 없음 | 계약서 상 요구가 있을 때 켬 |
| P3 | 범용 자산 가져오기(CSV, nmap XML) | artex 는 ScopeSentry 전용 동기화 | `scope.json` 수동 편집 | 특정 제품 전용 동기화는 가져오지 않음 |

### I2. 개선 후보(이미 있는 기능 강화)

| 우선 | 기능 | 근거 | 현재 상태 | 비고 |
|---|---|---|---|---|
| P1 | **작업 단위 다단계 루프** | artex worker 는 의도 하나를 여러 도구 호출로 끝까지 진행. Strix: 에이전트들이 발견 공유·취약점 연결 | 작업 1건 = 도구 1개(+첫 정찰 최대 3회) | 단계마다 `policy.decide()` 단일 경로 유지(§8-1). 순차 실행 결정은 유지 |
| P2 | **공격 체인 목록 유지**(라운드를 가로지르는 공유 todolist) | artex planner todolist | `depends_on` 은 한 응답 안에서만 | 체인 단계 완료 판정은 fact 존재로(Python) |
| P2 | **컨텍스트 압축** | artex cold-graph digest(오래된 노드 묶음 요약) | TOOLS 블록 글자수 절단(`a59faf9`)이 이미 압박 신호 | 작은 컨텍스트의 로컬 모델에 특히 중요. 요약은 inferred 로 표시(관찰과 구분) |
| P2 | **일괄 재검증**("조치 확인" 실행 단위 버튼) | NodeZero 1-Click Verify, Escape 회귀 테스트 에이전트 | finding 단위 `create_retest` 만 | H2(실행 비교)와 같은 판정 규칙 재사용 |
| P2 | 정렬 기준 재정의 | 상용 도구는 익스플로잇 가능성·영향 기준 정렬 | D7 이후 기준 없음 | D7 유지: "판정 강도(사람 > 규칙 > LLM 교차 > LLM 단독) + 증거 수 + 최근 관찰" |
| P3 | worker 간 과정 검색 | artex `search_all_worker_traces` | 증거·fact 만 공유 | |
| P3 | 종료 직전 정리(wrap-up) | artex: 단계·시간 소진 직전 미기록 결과 저장 | 벽시계 타임아웃 시 그대로 종료 | |
| P3 | 실시간 스트림(SSE)·곁질문(`/btw`)·알림 채널·전송 이력 | artex activity/log stream, sidequestion, notify | 폴링·웹훅 | |

### I3. 수정 후보

- H1~H7(섹션 H).
- 도구 위험도 등급 흔적: `864daaa` 에서 read/write/dangerous 를 없앴는데 `explore.py` 모듈 설명("dangerous 도구는 자율 제안에서
  뺀다"), `audit/models.py` `RISK_LEVELS`, `config/mcp_servers.json` 도구 설명의 write/dangerous 표기가 남아 있다. 동작은
  `read_only` 기준으로 맞으나 문서·주석이 어긋나 LLM 프롬프트로 흘러들 위험이 있다.

### I4. 도입하지 않을 것 / 삭제 후보

| 대상 | 판단 | 사유 |
|---|---|---|
| artex "LLM 대체 승인"(intercept judge) | 도입 안 함 | 승인 필요 작업을 모델이 대신 승인 — §8-4(불명확 시 거부)·§10(최종 승인은 사람)과 충돌 |
| artex worker 동시 실행(기본 3) | 도입 안 함 | Worker 순차 실행 결정 유지. 깊이는 I2 다단계 루프로 |
| artex ScopeSentry 동기화 | 도입 안 함 | 특정 제품 전용 — I1 범용 자산 가져오기로 대체 |
| llmpool, selfupdate | 계속 제외 | E 섹션 사유 그대로 |
| 알림 `min_severity`(스키마 폐지 표시), `RISK_LEVELS` | 다음 정리 주기에 삭제 | 폐지 표시 기간 후 완전 제거 |

### I5. 조사 출처

- artex-global: https://github.com/jiwoochris/artex-global
- XBOW 검증 에이전트: https://xbow.com/blog/ai-pentesting-strengths-weaknesses-xbow-fills-gaps
- NodeZero Find–Fix–Verify: https://horizon3.ai/intelligence/blogs/fix-what-matters-most-six-new-nodezero-capabilities-that-redefine-risk-based-vulnerability-management/
- Burp AI / Burp AT: https://portswigger.net/burp/documentation/burp-ai , https://portswigger.net/blog/introducing-burp-at
- PlexTrac: https://plextrac.com/platform/overview/
- PentAGI: https://github.com/vxcontrol/pentagi
- Shannon: https://github.com/KeygraphHQ/shannon
- Strix: https://pypi.org/project/strix-agent/1.3.0/
- Escape 다중 사용자 테스트: https://docs.escape.tech/documentation/dast/multi-user-testing/ , AI Pentesting: https://docs.escape.tech/documentation/validate/

---

## J. 작업 단위 다단계 루프 (I2 P1, 2026-11-21 작성, JD1~JD4 확정, 구현 완료)

사용자가 I 후보 중 "작업 단위 다단계 루프"를 다음 작업으로 골랐다(2026-11-21). I 섹션 규칙대로 구현 전에 현재 구조·설계·
결정 표를 먼저 남긴다.

### J0. 현재 구조 (코드로 확인함)

- 탐색 작업 1건(`backlog_items.kind='exploration'`) = `worker._run_exploration()`: `_worker_decide()`(Worker LLM 이 같은
  대상·read 전용 도구 안에서 Planner 제안을 바꿀 수 있음) → `run_tool()` **1회** → fact 노드 1개(`yields`) →
  `_promote_exploration_finding()`(결정론적 신호 판정) → `_resolve_retest()`. 다음 행동은 fact 가 남긴 change_event 로
  coordinator 가 깨어나 `planner.plan()` → `explore.propose()`(LLM 호출, 최대 3제안)를 다시 거쳐야 생긴다.
- 즉 "로그인 폼 발견 → 같은 폼에 매개변수 바꿔 재요청 → 응답 비교" 같은 한 의도 안의 후속 단계가 매번 **전체
  재계획 1회**(컨텍스트 재구성 + Planner LLM 호출 + 정책 사전판정 + 큐 점유)를 거친다.
- 이미 있는 다단계 선례: `explore._bootstrap_probes()` — 첫 라운드에 한해 LLM 이 read 전용 도구를 한 턴에 하나씩
  최대 3회 직접 실행(`PROBE_LOG` 로 직전 결과를 보여 줌, 빈 tool = 중단), 모든 호출은 `worker.run_tool()` →
  `policy.decide()` 를 그대로 거친다. 이번 설계의 뼈대로 쓴다.
- 스키마는 이미 다단계를 받는다: `tool_invocations.step_no`(체크리스트 작업은 이미 한 작업에 여러 단계),
  `traces.get_worker_trace(backlog_item_id, step_nos)`, 실행 기록 탭의 `#step_no` 표시. **새 마이그레이션 불필요.**
- 놓치면 안 되는 지점 2개:
  1. 임대: `lease_s` 기본 300초. 단계마다 LLM 호출(로컬 Ollama 수십 초) + 도구 호출이 쌓이면 300초를 넘길 수 있고,
     `backlog.reclaim_expired()` 가 실행 중인 작업을 READY 로 되돌린다(웹 백그라운드 스레드 + CLI 동시 실행 시).
  2. 중복 제안: `explore._context()` 의 ALREADY_TRIED 는 `backlog_items.payload`(Planner 제안)만 본다 — 작업 안에서
     추가로 실행한 단계는 Planner 에게 안 보여 같은 호출을 다음 라운드에 또 제안할 수 있다(§6).
- 레퍼런스: artex-global 은 "worker 가 의도 하나를 여러 도구 호출로 끝까지 진행"한다는 것까지만 확인(I0, 내부 동작
  미확인). 로컬 artex 는 이 PC 에 없어 **미확인**. 설계는 레퍼런스 이식이 아니라 우리 probe 루프 선례의 확장이다.

### J1. 설계(제안)

`_run_exploration()` 의 1단계(지금 동작 그대로) 뒤에 **같은 의도·같은 자산** 안의 후속 단계 루프를 붙인다.

1. 단계 2..N 마다 Worker LLM 에 `INTENT`(rationale·expected_evidence·stop_condition) + `STEP_LOG`(이 작업에서 이미
   실행한 단계의 tool/args/성공 여부/발췌 600자/evidence_id — 신뢰 불가 데이터로 표시) + `TOOLS`(worker 역할에 보이는
   read 전용 도구만)를 주고 `{tool, args, rationale}` 하나를 받는다. 빈 tool = 의도 달성 또는 더 할 것 없음 → 종료.
2. 실행은 **`run_tool(ctx, it, wr, step_no, "explore", tool, args)` 단일 경로**(§8-1). 대상은 그 작업의 `asset_id`
   고정 — 다른 자산은 Planner 경로로만(새 대상 확장은 다음 라운드 계획의 몫).
3. 단계마다 지금과 같은 fact 노드(`yields`, 같은 intent) + 신호 판정 + 출처 체인 — G5 provenance, H2 실행 비교,
   finding 중복 제거가 **수정 없이** 그대로 적용된다(3단계에서 뜬 SQLi 도 정상 finding).
4. 종료 조건(하나라도): 빈 tool / 단계 상한(JD1) / read 전용·등록·worker 가시 도구가 아님(거부 기록 후 종료) /
   `policy.decide()` 가 ALLOW 아님(승인 필요·범위 밖 — 작업 안에서 해결 불가, 기존 승인 경로로 넘김) / 같은
   tool+args 반복(§6) / 연속 실패 2회 / LLM 오류(조용히 1단계 결과로 끝냄, §7) / 실행 CANCELLED·중지 스위치·
   벽시계 마감(coordinator 의 `_stop_reason` 과 같은 검사를 단계 사이에 수행). 종료 사유는 `audit_events`
   (`task_steps_finished`)에 남긴다.
5. 임대 갱신: 단계마다 `lease_until = now() + lease_s`(`lease_owner` 일치 조건) — 실행 중 회수 방지.
6. ALREADY_TRIED 보강: `explore._context()` 에 "이 실행에서 실제로 실행한 탐색 단계(tool_invocations, step_no>1)"를
   추가해 Planner 가 작업 안에서 이미 한 호출을 다시 제안하지 않게 한다.
7. 작업 상태: 한 단계라도 증거를 냈으면 SUCCEEDED, 하나도 못 냈으면 지금처럼 FAILED.
8. 적용 제외(1단계만, 지금과 동일): 재검증 작업(`retest_of_finding` — 원래 호출을 그대로 재현해야 의미가 있음),
   read 전용이 아닌 도구로 시작한 작업(승인이 정확한 tool+args 해시에 묶임), 체크리스트 작업, LLM 없는 실행.

가드레일 대조(§4-1 4단계): 실행 경로는 `run_tool()` 하나뿐이고 단계마다 `policy.decide()`(중지 스위치·범위·인터셉트
포함)를 다시 받는다. write/승인 필요 도구는 루프에서 고를 수 없어 승인 우회 경로가 생기지 않는다. LLM 출력은
스키마 검증 후 등록 도구·인자로만 쓰이고 셸/SQL 로 직접 가지 않는다(§8-7). 단계 출력은 신뢰 불가 데이터로 표시해
프롬프트에 넣는다(§8-5/6).

### J-결정. 구현 전 사용자 확인 필요

| ID | 질문 | 제안 기본값 |
|---|---|---|
| JD1 | 작업 1건 안의 단계 수 상한을 둘지. §5/§8-10 은 "자율 탐색은 하드 리밋 없음"인데, 이건 실행 전체 예산이 아니라 **작업 하나의 내부 루프**가 끝없이 돌지 않게 하는 종료 장치(§6, probe 루프의 "최대 3"과 같은 성격)다 | 상한 둠. `workbench.json` 의 `max_task_steps`(기본 5, 1 이면 지금 동작). 실행 전체 탐색 수는 계속 무제한 |
| JD2 | 기본으로 켤지 | 켬(LLM 사용 실행에 한해). 끄려면 `max_task_steps: 1` |
| JD3 | 단계 2..N 의 도구 선택 범위 | 같은 자산, worker 역할에 보이는 read 전용 도구만(`_worker_decide` 와 동일 범위) |
| JD4 | 정책이 ALLOW 가 아닌 단계(승인 필요·범위 밖)를 만나면 | 그 단계는 기존처럼 SKIPPED·거부 증적으로 남기고 루프 종료. 승인 대기 작업으로 자동 전환하지 않음(승인은 Planner→백로그 경로로만) |

**사용자 확정(2026-11-21)**:
- JD1 = **상한 없음**(제안 기본값과 다름). 종료는 빈 tool / 같은 tool+args 반복 / 연속 실패 2회 / 정책 비허용 / 등록·가시
  도구 아님 / LLM 오류 / 취소·중지 스위치·벽시계 마감뿐. 그래서 J1-4 의 "단계 상한"과 J-작업순서의 `max_task_steps` 는
  만들지 않았고, 켜고 끄는 건 불리언 `multi_step_tasks` 로 바꿨다.
- JD2 = 켬(기본 `multi_step_tasks: true`).
- JD3 = "**도구 범위 기능을 삭제**" — 루프 안 단계의 read 전용 제한을 두지 않는 것으로 해석했다. worker 역할에 보이는
  등록 도구 전부가 후보이고 실행 여부는 단계마다 `policy.decide()`(인터셉트 규칙 포함) 하나가 정한다. "같은 자산"
  고정은 도구 범위가 아니라 정책의 범위 판정 기준이라 유지했다. 기존 기능(1단계 `_worker_decide` 의 read 제한,
  F3a 의 역할별 `hidden_from` 가시성)은 건드리지 않았다 — 더 넓은 의미였다면 별도 작업으로 다시 정한다.
- JD4 = 거부 기록 후 루프 종료(제안 기본값).

**구현 완료(2026-11-21)** — 마이그레이션 없음.
- `worker.py`: `_run_exploration` 을 `_explore_step`(단계 하나 = run_tool → fact(`yields`, payload 에 `step`) → 신호 판정)
  + `_continue_steps`(루프)로 나눔. 단계마다 임대 갱신, `_steps_stop_reason`(중지 스위치·`ctx.deadline`·CANCELLED),
  종료 사유는 `audit_events.task_steps_finished`(steps·reason·model). 재검증 작업·1단계 정책 비허용·설정 꺼짐·LLM 없음이면
  1단계만. 한 단계라도 증거를 내면 SUCCEEDED.
- 루프의 TOOLS 메뉴는 그 실행의 `allowed_tools` 로도 거른다(차단은 여전히 policy.decide). 실제 실행 검증 중에 발견:
  기존 planner/probe/`_worker_decide` 의 TOOLS 메뉴는 `--tools` 로 제외한 도구(예: `mcp:burp/send_http1_request`,
  Ghidra MCP 도구 전부)를 그대로 보여 줘서, 모델이 그걸 제안 → 정책 DENY → 라운드 낭비가 반복됐다. 이번엔 새 코드에만
  적용했고, 기존 세 경로의 같은 수정은 **후속 과제**로 남긴다.
- `runs.RunContext.deadline`(coordinator 가 채움), `config.multi_step_tasks`, `prompts.catalog` 에 `worker_step_system`
  ("작업 안 후속 단계(J)", 웹 에이전트 화면에서 편집 가능), `explore._context` ALREADY_TRIED 에 2단계 이후 실행분 추가,
  `config/workbench.example.json` 에 옵션 표기.
- 단계 프롬프트는 실제 모델로 골랐다: 기록된 실제 요청을 qwen2.5:7b 로 재생해 보니 처음 문구는 기대 증거(HTTP 응답
  헤더)가 아직 없는데도 5/5 멈췄다. "기대 증거가 STEP_LOG 에 없으면 멈추지 말 것"을 넣은 문구는 5/5 `net.http_head` 를
  골랐고, 이미 다 모은 상태에선 두 문구 모두 1단계와 똑같은 호출을 골라 Python 반복 차단으로 끝났다(종료를 모델 판단에만
  맡기지 않는 이유).
- 테스트 `tests/unit/test_task_steps.py` 16개: 다단계 진행·단계별 fact·임대 갱신, 2단계 증거의 반사형 XSS 신호가
  RULE_CONFIRMED finding 으로 연결됨, 상한 없음(9단계), 반복 차단, 미등록
  도구, 실행 허용 목록 밖 도구, 비 read 도구 허용(JD3), 정책 비허용 종료(JD4), 연속 실패 2회, 벽시계 마감, 중지 스위치,
  실행 취소, LLM 오류 폴백, 재검증 제외, 설정 꺼짐, ALREADY_TRIED 반영. 전체 382 통과(실패 0).
- 실제 실행 확인(로컬 Ollama qwen2.5:7b, 대상 `localhost`, 도구 `net.http_head`/`net.dns_resolve`): 작업 하나가
  `net.dns_resolve` → `net.http_head :3000`(연결 거부 — 프런트 서버가 꺼져 있었음) → `net.http_head :8420` 3단계로 진행 후
  반복 차단으로 종료, 다른 작업은 `/api` → `:8420` → `/api/v1` → `/api/v2` 4단계로 모델이 스스로 이어 감. 전 단계
  `ALLOW`, 실행 기록 탭에 `#1`~`#4` 표시를 브라우저로 확인. 검증용 실행 3건은 소프트 삭제로 정리.
- **BLOCKED**: J-작업순서 4의 본래 대상(baseline-demo, `localhost:9999` docker-compose)은 Docker Desktop 이 꺼져 있고 demo
  저장소가 이 PC 작업 폴더에 없어 확인 못 함. 2단계 이후 신호 → finding 은 가짜 도구 단위 테스트로만 확인했고, 실제
  취약 대상에서 실제 모델이 그 단계까지 가는 것은 **미확인**.

### J-작업 순서(결정 후)

| 순서 | 작업 | 마이그레이션 |
|---|---|---|
| 1 | `config.py` `max_task_steps` + `worker._run_exploration` 루프(종료 조건·임대 갱신·감사 기록) + Worker 단계 프롬프트(`prompts` 등록, 웹에서 편집 가능) | — |
| 2 | `explore._context` ALREADY_TRIED 보강 | — |
| 3 | 테스트 `test_task_steps.py`: 다단계 진행·빈 tool 종료·상한·반복 차단·비 read 도구 거부·정책 비허용 시 종료·재검증 제외·임대 갱신·각 단계 fact/신호 판정·ALREADY_TRIED 반영 | — |
| 4 | 실제 로컬 대상(baseline-demo)으로 브라우저 확인(실행 기록 탭에 `#2`, `#3` 단계 표시) | — |

---

## K. 자체 HTTP 요청 도구와 인증 세션 (2026-11-24 작성, KD1~KD4 확정, 구현 완료)

2026-11-24 현업 관점 평가의 1순위("페이로드를 보낼 수단이 없다", "로그인 뒤를 시험할 수 없다")다. I1 의 P1 "인증
세션 관리"와 같은 항목이며, 다중 계정 권한 테스트(IDOR/BOLA)의 전제다.

### K0. 현재 구조 (코드로 확인함)

- 내장 HTTP 도구는 `net.http_head`(HEAD 만, `audit/adapters/net_tools.py`) 하나. 메서드·헤더·본문을 지정한 요청은
  Burp MCP `send_http1_request`(Burp 실행 중일 때만, 매번 승인)에만 의존한다.
- 재사용할 것: `audit.safe_http.opener()`(리다이렉트 안 따라감·환경 변수 프록시 무시, H5/H6), 인터셉트 규칙의
  `arg_pattern`(인자 JSON 정규식 — 메서드별 승인이 규칙만으로 가능), `fingerprint.locate()`·`signals.classify_csrf()`
  의 원시 HTTP 요청 파서(G1/H1).
- 비어 있는 것: 계정·세션 저장/로그인 절차 없음. `audit.policy.mask_secrets` 는 `Cookie`/`Set-Cookie` 값을 가리지
  않는다 — 세션을 붙이면 세션 값이 증거 인자·LLM 발췌로 그대로 흘러간다.
- `test_intercept_rules_cover_nonread_tools` 는 "비읽기 도구마다 빈 인자로도 걸리는 규칙"을 요구한다 — 메서드별
  조건부 규칙을 쓰면 이 테스트의 기준을 "그 도구를 이름으로 지정한 규칙이 있다"로 바꿔야 한다.

### K1. `http.request` 도구 (설계)

- 인자: `{url(절대 URL, 범위 검사), method(enum), headers(객체, 선택), body(문자열, 선택), session(세션 이름, 선택)}`.
  응답: `{status, headers, body(최대 max_bytes), redirect_not_followed?}` 를 원시 HTTP 응답 형태 텍스트로 증거 저장.
- 실행은 `safe_http.opener()` 그대로(3xx 는 따라가지 않고 Location 만 기록 — 따라가려면 새 호출이 정책을 다시 받음).
- `read_only=False`(POST 재시도 방지). 승인은 인터셉트 규칙으로만(KD1).
- `signals`/`fingerprint` 에 구조화 인자 → 원시 요청 문자열 렌더러 하나를 추가해 기존 신호 판정·fingerprint v2·CSRF
  분류가 이 도구에도 그대로 적용되게 한다.
- `Host` 헤더는 인자로 덮어쓸 수 없다(URL 의 호스트로 고정) — 평가 3절의 가상호스트 우회 우려를 이 도구에서는 막는다.

### K2. 인증 세션 (설계)

- 설정 `config/auth_sessions.json`(비밀값 없음, Git 추적 가능): 세션 이름마다 `target_id`, 방식, 자격 증명을 담은
  **환경 변수 이름**(`env_from`, E 섹션 MCP 패턴). DB·설정 파일에 비밀번호·토큰 평문을 두지 않는다.
- 방식(KD3): `static`(운영자가 직접 로그인해 얻은 쿠키/헤더 값을 환경 변수로 넘김 — SSO·MFA 대상도 커버),
  `form`/`json`(로그인 요청 템플릿 + `{{username}}`/`{{password}}` 치환, 응답의 Set-Cookie 또는 JSON 토큰 경로를 세션으로
  저장). 로그인 요청도 범위 검사·증거·감사 로그를 남긴다.
- 세션 상태는 실행 프로세스 메모리에만(재시작하면 다시 로그인). LLM 에게는 세션 **이름**만 보인다.
- 마스킹: 세션 값·자격 증명 값은 알려진 비밀로 등록해 증거 인자·발췌·LLM 프롬프트에서 가린다(KD4).
- 범위 밖(이번에 안 함): TOTP, 브라우저 녹화 로그인(Playwright), 다중 계정 비교 신호(IDOR/BOLA) — 세션이 생긴 뒤 별도 항목.

### K-결정. 구현 전 사용자 확인 필요

| ID | 질문 | 제안 기본값 |
|---|---|---|
| KD1 | 메서드별 승인 | GET/HEAD/OPTIONS 는 자동, POST/PUT/PATCH/DELETE 는 인터셉트 규칙으로 사람 승인 |
| KD2 | 인자 형식 | 구조화 인자(method/url/headers/body) — 작은 로컬 모델이 원시 요청보다 정확히 만든다 |
| KD3 | 세션 획득 방식(1차) | `static` + `form`/`json` 둘 다 |
| KD4 | 증거 원본 파일의 세션 값 | 자리표시자(`{{session:이름}}`)로 바꿔 저장, 응답의 Set-Cookie 값도 가림 |

**사용자 확정(2026-11-24)**:
- KD1 = **모두 자동**(제안 기본값과 다름) — http.request 에 인터셉트 규칙을 두지 않는다. `read_only=False` 는 재시도
  안전성(POST 를 다시 보내지 않음) 때문에 유지하고, `test_intercept_rules_cover_nonread_tools` 에 결정 근거와 함께 예외로
  명시했다(다른 도구의 규칙 깜빡임은 계속 잡힘). 운영자가 나중에 `intercept_rules.json` 에 규칙을 추가하면 바로 적용된다.
- KD2 = "60~80B 모델이 감당 가능한 수준" — 사용할 모델이 60~80B 급이라 **구조화 인자와 원시 요청(`raw`) 둘 다** 받는
  것으로 해석했다. `url` 은 항상 필수이고 유일한 범위 기준이며, Host 는 항상 `url` 에서 온다(raw 로도 못 바꿈).
- KD3 = static + form/json. KD4 = **원본 그대로**(보낸 요청 증거에 세션 값이 남음). LLM 발췌·DB 인자에서는 가린다.

**구현(2026-11-24)** — 마이그레이션 없음.
- `src/diagnostic_workbench/http_tool.py`: `http.request`(safe_http 그대로 — 리다이렉트 안 따라감·환경 프록시 무시,
  Host 고정, raw 절대 대상이 다른 호스트면 거부, `insecure` 로만 TLS 검증 끔, 브라우저 UA 기본) + `SessionStore`
  (`config/auth_sessions.json`, 예시 `config/auth_sessions.example.json`; static/form/json, 로그인 1회 후 재사용, 재발급
  쿠키 반영, 로그인 URL·요청 URL 이 세션 대상 범위 안인지 확인, 프로세스당 홈별 저장소 하나).
- 증거: 본 증거 = **응답만**, 보낸 요청(+로그인 교환, 비밀번호 제외) = `ToolOutput.attachments` → `run_tool` 이
  `derived_from` 파생 증거(`<req>:request`, `message/http`)로 저장. 설계 중 발견: 요청과 응답을 한 덩어리로 두면 XSS
  검사(`text.find(probe)`)가 요청 속 페이로드를 늘 '반사'로 잡는다 — **Burp MCP `send_http1_request` 출력도 요청+응답을
  함께 담고 있어 같은 오판 가능성이 있다(미확인, 후속 점검 대상)**.
- 파서 연동: `signals.http_request_text()` 가 http.request 인자를 원시 요청으로 그려 CSRF 분류·fingerprint v2 가 그대로
  적용된다(fingerprint 는 이 경우 그 요청에서만 매개변수를 뽑는다 — url/body 키 이름이 매개변수로 섞이지 않게).
- 마스킹: `mask_secrets` 에 `Cookie`/`Set-Cookie`/`Authorization` 값(원시 헤더 줄·JSON 둘 다) 추가. 세션 값·자격 증명·
  토큰은 알려진 비밀로 등록돼 fact 발췌(`worker._explore_step`)와 교차 검증 증거(`explore.verify_llm_finding`)에서 가린다.
- 테스트: `test_http_request_tool.py` 17개(로컬 HTTP 서버·임시 설정 홈 — 응답/요청 분리, Host 고정, raw 다른 호스트
  거부, 리다이렉트 미추적, POST·raw, 범위 밖 URL 거부, static/form/json 세션, 로그인 실패, 쿠키 재발급, 세션 대상 밖
  거부(요청 전에 막음), 환경 변수 누락, XSS 신호가 요청이 아닌 응답만 봄, fingerprint 매개변수, CSRF 분류, 쿠키 마스킹)
  + `test_http_request_worker.py` 1개(실제 DB: 파생 증거 저장, 발췌 가림). 전체 400 통과(실패 0).
- 구현 중 발견·수정: static 쿠키를 `이름=값` 통째로만 비밀 등록해 값만 되돌아오면 발췌에서 안 가려지던 것.

**미확인(BLOCKED)**: 실제 모델 실행 검증. qwen2.5:7b 로 `--tools http.request` 실행을 15분 돌렸으나 도구 호출 0건 —
Planner 가 매 라운드 이 실행에서 허용되지 않은 `mcp:burp/send_http1_request` 만 제안해 정책 DENY 가 반복됐다. 원인은 J 에서
후속 과제로 남긴 "planner/probe/`_worker_decide` 의 TOOLS 메뉴가 실행 허용 목록으로 걸러지지 않음"이며, 이제 http.request
의 실사용을 직접 막는다. 60~80B 모델로도 아직 확인하지 않았다(이 PC 에 없음).

**막힘 해소(2026-11-24, 사용자 지시 "지금 고쳐줘")** — LLM 도구 메뉴 수정 두 가지:
1. `prompts.visible_tools(..., allowed)` 로 planner(`explore._context` — 최초 정찰 프로브도 같은 TOOLS 를 씀)·
   `_worker_decide`·J 단계 루프 메뉴를 실행의 `allowed_tools` 로 거른다(J 에서 루프에만 넣었던 걸 한 곳으로 모음).
2. 별개의 원인을 함께 발견: planner 가 도구를 `set(scope_args 종류) <= 대상 유형` 으로 글자 그대로 비교해서 host 대상
   실행에서 url 인자 도구(`http.request`, `net.http_head`)가 **메뉴에서 통째로 빠지고 있었다**. 정책은 host 대상에
   url 인자를(그 반대도) 받으므로 `prompts.scope_kinds_fit()`(path↔path, host/url↔host/url)로 바꿨다.
- 테스트 `test_tool_menu.py` 4개(판정 표, 허용 목록 필터, 실제 `_context` 의 TOOLS 에 host 대상에서도 url 도구가 나오고
  허용 목록 밖은 빠짐). 전체 404 통과(실패 0).
- 실제 실행 재확인(qwen2.5:7b, `--tools http.request`, 대상 localhost:3000): 막히기 전 0건이던 제안이 받아들여지고(accepted 1)
  작업 하나가 `http.request` 9단계를 전부 ALLOW 로 실행, 단계마다 본 증거(응답 13,236바이트) + 파생 증거(보낸 요청,
  `message/http`)가 저장됨을 DB 로 확인. 검증용 실행은 소프트 삭제.
- 실측으로 드러난 한계(후속): 7B 모델이 같은 `GET /login` 을 브라우저 헤더만 바꿔 8번 더 보냈다 — 반복 차단은 tool+args
  완전 일치만 보므로 헤더만 다른 사실상 같은 요청을 못 막고, 단계 상한이 없어(JD1) 그만큼 낭비된다. 최초 정찰 프로브는
  read 전용만 받아 `http.request` 를 거부한다(다음 라운드 planner 가 대신 제안함 — 의도된 동작).
- 인증 세션(static/form/json)은 로컬 HTTP 서버 단위 테스트로만 확인했다 — 실제 로그인이 필요한 대상으로 모델 실행은
  **미확인**(baseline-demo 가 꺼져 있음).

---

## L. 결정론적 탐지 신호 오탐 수정 (2026-12-01 작성, LD1~LD4 확정, 구현 완료)

2026-11-24 현업 관점 평가의 2순위. 자동 신호(`src/audit/signals.py`)가 만든 finding 은 상태가 CANDIDATE 이지만 화면엔
"규칙 확정"으로 보이고, 재검증(REPRODUCED/FIXED)·실행 비교(G6/H2)·LLM 교차 검증의 근거로도 쓰인다 — 오탐이 그대로 번진다.

### L0. 재현(2026-12-01, 현재 코드에 직접 입력)

| 입력 | 실제 | 현재 판정 |
|---|---|---|
| Burp `send_http1_request` 출력, 응답은 반사 안 함 | 요청 줄에만 페이로드 | XSS 일치 |
| `{{7*7}}` 보냄, 페이지에 "Showing 49 results" | 평가 안 됨 | SSTI 일치 |
| 상태 변경 요청에 302 → /login | 세션 없어 튕김 | CSRF 일치 |
| `;id` 보냄, 문서 페이지에 "Linux server 5.15.0" | 명령 실행 아님 | CMDI 일치 |
| JSON API(`application/json`)가 입력을 되돌려줌 | 실행 불가 문맥 | XSS 일치 |

### L1. 수정 설계(결정 불필요한 것)

1. **응답만 본다**: Burp 래퍼(`httpRequest=… , httpResponse=…`)면 `httpResponse=` 뒤만 판정 대상으로 쓴다(모든 신호 공통).
   K 의 `http.request` 는 이미 응답만 저장한다.
2. **XSS 문맥**: 응답 헤더에 Content-Type 이 있으면 HTML 계열(`text/html`, `application/xhtml+xml`)일 때만 일치. 반사 지점이
   HTML 주석·`<textarea>`·`<title>`·`<noscript>`·`<xmp>` 안이면 불일치.
3. **CSRF**: 성공은 2xx 만. 3xx 는 로그인 리다이렉트일 수 있어 불일치(보류 사유 기록).
4. **CMDI**: 페이로드에 쓴 명령과 그 명령 고유의 출력이 짝이 맞아야 일치(`id`→`uid=…gid=`, `cat /etc/passwd`→`root:x:0:0`,
   `uname`→커널 문자열). Windows 추가: `whoami`→`도메인\사용자`, `type …win.ini`→`[fonts]`, `ver`→`Microsoft Windows [Version`.
   XXE/SSRF 증거에도 `win.ini` 의 `[fonts]` 추가.
5. **SSTI**: `{{7*7}}` 고정 대신 임의의 `{{a*b}}`(`${}`·`<%= %>`·`#{}` 동일)를 인식하고 그 곱을 찾는다.
6. 화면 라벨 "규칙 확정" → "자동 신호"(검토 전이라는 뜻이 드러나게).

### L-결정. 구현 전 사용자 확인 필요

| ID | 질문 | 제안 기본값 |
|---|---|---|
| LD1 | 검증 모델(verifier_model) 없이 LLM 이 단독으로 낸 finding 을 곧바로 CONFIRMED 로 두는 경로 | 막는다 — 검증 모델이 없으면 LLM_PROPOSED·NEEDS_REVIEW 로 남겨 사람이 본다 |
| LD2 | SSTI 곱이 흔한 수(3자리 이하, 예: 49)일 때 | 불일치(사실로만 남김). Planner/Worker 프롬프트에 큰 수(예: `{{1337*7331}}`)를 쓰라고 안내 |
| LD3 | SQLi 오류 기반·불린 차등의 기준 응답 | 같은 실행의 기존 증거(같은 자산·메서드·경로, 페이로드 없음)와 비교 — 기준에도 같은 DB 오류가 있으면 불일치. 기준이 없으면 지금처럼 판정(추가 요청은 보내지 않음) |
| LD4 | XSS 판정 시 응답 헤더가 없는 출력(헤더를 안 주는 도구) | 지금처럼 HTML 로 간주 |

**사용자 확정(2026-12-01)**: LD1 = 막기, LD2 = **일치 유지**(제안 기본값과 다름 — `{{7*7}}`→49 도 일치, 대신 사유에
"흔한 수라 우연 가능성 배제 못함"을 적는다), LD3 = 기존 증거로만, LD4 = HTML 로 간주.

**구현 완료(2026-12-01)** — 마이그레이션 없음.
- `signals.response_text()` 로 모든 신호가 **응답만** 본다(Burp 래퍼의 `httpResponse=` 뒤). 래퍼의 줄바꿈은 한 번 또는 두
  번 이스케이프된 글자로 들어오므로 헤더/본문 구분이 둘 다 받는다.
- XSS: Content-Type 이 있으면 HTML 계열만, 주석·`textarea`/`title`/`noscript`/`xmp`/`noembed`/`iframe`/`plaintext` 안이면
  불일치(페이로드가 그 문맥을 닫고 나오면 일치). 긴 인자(원시 요청 전체)에서 XSS 조각만 뽑아 찾는다 — 응답만 보게 되면서
  "인자 전체 문자열을 찾던" 방식이 Burp 의 진짜 반사까지 놓치는 걸 테스트가 잡아 함께 고침. URL 인코딩된 페이로드도 디코딩해 찾음.
- CSRF: 성공은 2xx 만, 3xx 는 사유와 함께 불일치. SSTI: 임의의 `a*b`(네 가지 구문), 곱이 다른 수의 일부면 불일치.
- CMDI: 보낸 명령↔고유 출력 짝(id·cat /etc/passwd·uname·whoami(Windows)·type win.ini·ver). 분류기가 `&id=5` 같은 평범한
  매개변수를 CMDI 시도로 보던 기존 오분류도 수정(명령 뒤 `=` 면 제외). XXE/SSRF 증거에 `win.ini` 추가.
- SQLi(LD3, `worker._clean_baselines`): 같은 실행·자산·메서드·경로의 **페이로드 없는** 기존 증거를 기준으로, 기준에도 같은 DB
  오류가 있으면 불일치. 불린 차등은 기준 응답 2개 이상이면 그 길이 차이의 3배를 잡음 하한으로 쓴다. 추가 요청 없음.
- LD1: `create_llm_finding(provisional=True)` 가 기본. 교차 검증 모델이 없으면 LLM_PROPOSED·NEEDS_REVIEW 로 남고 확정 알림 없음.
- 화면 라벨: `VERIFICATION_LABEL` 키가 실제 값(RULE_CONFIRMED 등)과 달라 원문이 보이던 것을 고치고 "자동 신호(검토 필요)",
  "AI 제안(검토 필요)", "AI 교차 검증 동의", "사람 확인"으로 바꿈.
- 검증: L0 재현 5건 중 4건 불일치로 바뀜(SSTI 49 는 LD2 대로 일치 유지). 새 테스트 `test_signal_false_positives.py`(21개, SQLi
  기준 응답은 실제 DB·rollback). 의도적으로 바뀐 동작을 단언하던 기존 테스트 3개 갱신(LLM 단독 즉시 확정, 302 CSRF 성공 2곳).
  전체 426 통과(실패 0). `tsc`·`npm run build` 통과, 브라우저에서 두 라벨 표시 확인 후 검증용 실행 소프트 삭제.
- 남은 한계: 신호는 여전히 응답 하나(또는 참/거짓 한 쌍) 기반이다. 시간 기반·블라인드(OOB) 계열은 없음(I1 P2 외부 콜백 수신기).
  SQLi 기준 응답이 실행 안에 없으면 예전처럼 판정한다(LD3).

---

## M. 위험도·공식 체크리스트·보고서 템플릿 (2026-12-01, 평가 3순위 — 전부 보류로 확정)

현업 관점 평가 3순위("보고서를 그대로 납품할 수 없다")를 검토했으나 사용자가 세 항목 모두 지금은 하지 않기로 정했다.
구현 없음. 다시 꺼낼 때 이 표부터 본다.

| ID | 항목 | 확인한 현재 상태 | 결정(2026-12-01) |
|---|---|---|---|
| MD1 | finding 위험도(상/중/하·CVSS) | G-S(D7)로 개념 제거. `findings.severity` 는 읽기 전용 과거 값, `audit/pentest_report.py` 에도 위험도 칸 없음 | **D7 유지** — 도입하지 않음 |
| MD2 | 공식 체크리스트(KISA 주요정보통신기반시설 등) | 6개 항목 샘플(`sample-local-config`)만 탑재. 공식 항목은 원본 문서에서만 가져올 수 있음 | **건너뜀** — CLAUDE.md §13(체크리스트 모드 추후) 그대로. 원본 문서가 준비되면 기존 importer 로 |
| MD3 | 보고서 템플릿 | 결과보고서는 회사 템플릿(`templates/word/웹 모의해킹 결과보고서 탬플릿_*.docx` + 보안권고안)이 있어야만 생성. 이 PC 에 없음 | **나중에** — 내장 기본 템플릿·회사 템플릿 작업 모두 보류 |

---

## N. 범위 모델 확장 — CIDR·와일드카드 대상 (2026-12-01, 평가 4순위, ND1~ND4 확정, 구현 완료)

**결정(2026-12-01)**: ND1 = 이번엔 **CIDR·와일드카드 대상만**(포트 제한·테스트 시간대·해석 IP 검증·대상별 요청 간격은 하지 않음),
ND2 = `*.도메인` 은 도메인 자체(apex) 미포함, ND3 = 테스트 시간대 구분하지 않음, ND4 = 선호 없음 → 제안 기본값(cidr 대상은
IP 리터럴만, 호스트 이름 거부).

**구현** — 마이그레이션 없음(자산 kind 는 자유 문자열, cidr 대상은 자산 하나로 남고 작업 인자로 대역 안 개별 IP 를 씀).
- `audit/policy.host_matches(host, target)` 하나로 범위 판정을 모았다: host(정확·`*.도메인` 은 어느 깊이 서브도메인이든, apex 제외),
  url(그 URL 호스트), cidr(대역 안 IP 리터럴만, IPv4/IPv6). `check_host`·`check_url`·Burp 결과 필터(`adapters/burp.scope_filter`)·
  기록 프록시(`proxy._in_scope`/`_asset_id_for_host`) 가 전부 이 함수를 쓴다(예전엔 네 곳이 각자 문자열을 그대로 비교했다).
  리다이렉트 도착지 검사(`_check_landed_url`)와 세션 대상 검사(K)는 `check_url` 을 거치므로 자동으로 따라온다. 쓰이지 않게 된
  `burp.allowed_hosts()` 는 삭제.
- 설정 검증(`Policy` 생성 시): cidr 값은 `ipaddress.ip_network` 로 정규화, 와일드카드는 host 대상의 `*.도메인.최상위` 형태만
  (`*.com`·중간 `*`·url 대상 와일드카드 거부). 스키마 대상 유형에 `cidr` 추가.
- 함께 고친 잠재 결함: `policy.decide` 가 제외 목록이 있을 때 대상 값 자체를 이름 해석했는데, 범위 표현(`10.0.0.0/24`,
  `*.example.com`)은 해석에 실패해 **모든 호출이 '해석 불가'로 막혔을 것** — 범위 표현 대상 값은 문자열 제외 검사만 하고, 실제
  호스트는 인자 값으로 해석·검사한다.
- LLM 쪽: 도구 메뉴 유형 판정(`scope_kinds_fit`)이 cidr 를 네트워크 대상으로 인정, planner 입력에 범위 표현 대상이 있으면
  `TARGET_NOTES`(대역 안 개별 IP·구체 서브도메인을 쓰라) 추가, 자동 보강(enrich)은 `*` 값 건너뜀.
- 웹 설정의 범위 편집기에 "IP 대역(CIDR)" 유형 추가(브라우저로 표시 확인 — 실제 scope.json 은 저장하지 않음).
- 테스트 `test_scope_ranges.py` 10개(설정 검증, 와일드카드·CIDR·IPv6·기존 형태 회귀, check_host/url, 제외 목록이 있을 때 범위 대상
  값 미해석 + 제외 IP 는 여전히 거부, Burp 필터, 프록시, 메뉴 판정). 전체 436 통과(실패 0), `tsc`·`npm run build` 통과.
- 미확인: 실제 CIDR·와일드카드 대상으로 모델 실행은 하지 않음(이 PC 의 scope.json 은 localhost 하나).

---

## O. 검증된 외부 진단 도구 연동 — sqlmap·nuclei·ffuf·interactsh (2026-12-01, 평가 5순위, OD1~OD4 확정, 래퍼 구현 — 실제 도구 미설치)

**결정(2026-12-01)**: OD1 = 네 도구 모두, OD2 = **지금 설치하지 않고 유용한 도구를 기억해 두었다가 추후 일괄 설치**, OD3 = 자동
실행(승인 규칙 없음), OD4 = **증거로만**(도구가 '취약'이라고 해도 finding 자동 생성 안 함).

**구현** — `src/diagnostic_workbench/ext_tools.py`, `tools.make_tools` 에서 등록. 마이그레이션 없음.
- 바이너리가 있을 때만 등록(`workbench.json` 의 `sqlmap_path`/`nuclei_path`/`ffuf_path`/`interactsh_path` → PATH → `data/tools`).
  명시한 경로가 없으면 PATH 로 대신 찾지 않고 미등록. **이 PC 에는 넷 다 없어 현재 아무 도구도 추가 등록되지 않는다(동작 변화 없음).**
- 인자는 화이트리스트 스키마만, 명령줄은 고정 리스트로 조립(셸 없음):
  - `sqlmap.scan` {url, data, cookie, param, level 1~5, risk 1~2, technique} — `--batch --answers=follow=N --output-dir(임시)`,
    risk 3·`--os-shell`·`--file-write`·`--sql-query` 등은 스키마상 넣을 수 없다.
  - `nuclei.scan` {url, severity, tags, rate} — `-jsonl -silent -duc`, 자체 OOB 서버가 없으면 `-ni`(공개 interactsh 차단), 리다이렉트 추적(`-fr`) 없음.
  - `ffuf.fuzz` {url(FUZZ 필수), wordlist(`wordlists_dir` 또는 `data/wordlists/*.txt` 이름 중 하나), match_codes, extensions, rate} —
    단어 목록이 없으면 미등록, `-r`(리다이렉트) 없음, `-o` JSON 결과를 증거로.
  - `oob.new_payload`/`oob.poll` — `interactsh_server`(자체 호스팅)가 있을 때만. `oast.*`·`interact.sh` 공개 서버는 거부.
- 모든 도구: OS 프록시 환경 변수를 지운 채 실행(H6), `upstream_proxy` 는 각 도구 옵션으로만 전달. Kill Switch 는
  `tools._run_cancelable` 재사용. `read_only=False`(sqlmap·nuclei·ffuf — 재시도 안 함). 승인 규칙 없음은
  `test_intercept_rules_cover_nonread_tools` 에 OD3 근거로 예외 명시.
- 테스트 `test_ext_tools.py` 9개(가짜 실행 파일): 미등록 조건, sqlmap 고정 플래그·프록시 환경 제거·upstream 전달, risk 3/임의 옵션
  스키마 차단, nuclei 공개 OOB 차단/자체 서버 사용, ffuf 단어 목록 조건·JSON 결과, interactsh 공개 서버 거부·페이로드 추출,
  비정상 종료, Kill Switch. 전체 445 통과(실패 0).
- **미확인(실제 도구 없음)**: 각 도구의 실제 출력 형식, sqlmap 의 `--answers` 처리, nuclei 템플릿 안의 리다이렉트 설정,
  interactsh-client 의 세션 파일(`-sf`) 재사용·페이로드 출력 위치. 설치 후 실제 바이너리로 다시 확인해야 한다.

**추후 일괄 설치 목록(OD2)** — 설치는 다운로드라 그때 사용자 확인 후 진행:
| 도구 | 설치 방법(예) | 설정 키 |
|---|---|---|
| sqlmap | `pip install sqlmap` 또는 공식 git | `sqlmap_path` |
| nuclei + nuclei-templates | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` 후 `nuclei -ut` | `nuclei_path` |
| ffuf | `go install github.com/ffuf/ffuf/v2@latest` | `ffuf_path` |
| 단어 목록 | SecLists 일부(예: Discovery/Web-Content/common.txt) → `data/wordlists/` | `wordlists_dir` |
| interactsh-client + **자체 interactsh 서버** | `go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest`, 서버는 별도 호스팅 | `interactsh_path`, `interactsh_server` |

---

## P. 고객 데이터 수명주기 — 저장 암호화·보관기한·파기 (2026-12-01, 평가 6순위 — 전부 하지 않음으로 확정)

**확인한 현재 상태**: 증거 파일(`data/evidence/<run_id>/`)과 DB 의 고객 관련 텍스트(`evidence.args`, `tool_invocations.args`,
`model_calls.request_text/response_text`, findings, fact 발췌, `audit_events.details`)가 평문. `evidence`·`audit_events`·
`verdict_history`·`finding_review_history`·`finding_revisions`·`finding_llm_votes` 는 `forbid_change` 트리거로 추가 전용 —
앱 안에서 지울 방법이 없다. 증거 파일은 `evidence.py` 외에 다운로드 API·보고서 이미지 삽입·체크리스트 보고서가 원본을 직접 읽는다.

| ID | 질문 | 결정(2026-12-01) |
|---|---|---|
| PD1 | 저장 암호화 범위 | **암호화 안 함** — 디스크 암호화(BitLocker 등) 권고만 문서화(README §2 "고객 데이터 보관") |
| PD2 | 파기 방식 | **파기 기능 없음** — 추가 전용 설계 유지. 계약상 파기는 운영자가 앱 밖에서 직접 |
| PD3 | 보관기한 | **기한 없음** |
| PD4 | 기존 평문 증거 처리 | PD1 이 '안 함'이라 해당 없음 |

함께 한 일: README §2 설정 표가 K(`auth_sessions.json`)·J(`multi_step_tasks`)·N(`cidr`, `*.도메인`)·O(외부 도구 경로)를
반영하지 못하고 있어 같이 갱신. 코드 변경 없음.

---

## Q. 다중 사용자·역할 분리 (2026-12-01, 평가 7순위 — 전부 하지 않음으로 확정)

**확인한 현재 상태**: 웹 로그인은 `.env` 의 단일 공유 계정(`WORKBENCH_WEB_USER/PASSWORD`, 서명 쿠키 12시간). 인증이 필요한
엔드포인트 101개, 상태를 바꾸는 엔드포인트 52개가 그 이름을 `web:{user}`·`reviewer:{user}`·보고서 `approved_by` 로 남기지만,
계정이 하나라 기록으로 사람을 구분할 수 없다. 로그인 시도 제한 없음, 로그아웃은 쿠키만 지움(서명 쿠키는 만료까지 유효).

| ID | 질문 | 결정(2026-12-01) |
|---|---|---|
| QD1 | 계정·역할(관리자·테스터·검토자·승인자) | **하지 않음** — 단일 공유 계정 유지 |
| QD2 | 직무 분리(보고서·위험 작업 승인자 ≠ 진단 생성자) | **없음** |
| QD3 | 계정 관리 화면·CLI | **지금은 추가하지 않음** |
| QD4 | 로그인 잠금·서버측 로그아웃 | **그대로** |

코드 변경 없음. 웹 서버는 기본 `127.0.0.1` 바인딩이라 같은 PC 밖에서는 접근할 수 없다는 전제가 이 결정의 위험을 줄인다 —
`--host` 로 외부에 열 경우 이 표를 다시 검토할 것.

---

## R. 2026-11-24 현업 관점 평가 후속 — 처리 현황 요약 (2026-12-01)

| 순위 | 항목 | 결과 | 섹션 |
|---|---|---|---|
| 1 | 자체 HTTP 요청 도구 + 인증 세션 | 구현(세션은 로컬 테스트 서버로만 확인) | K |
| 2 | 탐지 신호 오탐 수정 + LLM 단독 확정 차단 | 구현 | L |
| 3 | 위험도·공식 체크리스트·보고서 템플릿 | 보류 | M |
| 4 | 범위 모델 확장 | CIDR·와일드카드만 구현(포트·시간대·해석 IP·대상별 간격은 안 함) | N |
| 5 | sqlmap·nuclei·ffuf·interactsh | 래퍼 구현, 도구는 추후 일괄 설치(실제 바이너리 미검증) | O |
| 6 | 저장 암호화·보관기한·파기 | 하지 않음(디스크 암호화 권고만) | P |
| 7 | 다중 사용자·역할 | 하지 않음 | Q |
| 8 | LLM 도구 메뉴를 허용 목록·대상 유형으로 축소 | 구현 | K(막힘 해소) |

평가 후속 후보 처리(2026-12-06): ① **구현** — 작업 루프의 '거의 같은 요청' 반복 차단: http.request 는 method·url·body·raw·session 이 같으면(헤더만 다르면) 같은 요청으로 보고 한 작업 안에서 `NEAR_REPEAT_MAX=3`회까지만 허용, 넘으면 종료 사유 `near_repeat`(`worker._near_key`). ② **구현** — 최초 정찰 프로브의 읽기 전용 판정을 `worker.is_read_call` 로 바꿔 read 도구 + http.request 의 GET/HEAD/OPTIONS(본문·raw 없음)를 허용(POST 등은 여전히 거부). 검증: `test_near_repeat.py` 3건, 실제 모델 실행은 미확인. 나머지(시간 기반·블라인드 신호는 U 로 구현(2026-12-06), 실제 도구 설치 후 O 재검증, 60~80B 모델 재검증)는 아래 그대로 미착수.

평가 중 나온 다른 후속 후보(미착수 — 위 ①② 제외): 작업 루프의 '거의 같은 요청' 반복 차단(헤더만 바꾼 같은 요청 — K 실측), 최초 정찰 프로브의
read 전용 제한과 http.request(K 실측), 시간 기반·블라인드 신호(L), 실제 도구 설치 후 O 재검증, 60~80B 모델로 J·K 재검증.

---

## S. 에이전트 구조 재편 — 역할 분담·검증 (2026-12-03 작성, S2-0~S2-5 부분 완료(Dispatcher 재배정 미구현) — 이후 단계는 SD 결정 필요)

사용자 요청(2026-12-03): "Reviewer 는 진단 모델과 다른 모델 1개가 심사, LLM 호출 상한 결함 수정 포함해서 에이전트 구조 변경
계획서". CLAUDE.md §14 순서대로 현재 구조 → 다른 도구 비교 → 설계 → 결정 표 → 작업 순서를 먼저 남긴다. 코드 변경 없음.

용어(이 섹션 전체): **역할(에이전트)** = 무슨 일을 하는가(프롬프트·응답 스키마·권한), **인스턴스** = 그 역할을 동시에
실행하는 단위 수, **모델** = 인스턴스가 부르는 LLM. 병렬화 = 인스턴스, 새 기능 = 역할, 판단 품질·독립성 = 모델.

**범위(사용자 확정 2026-12-03)**: S2-0 LLM 호출 상한 수정, S2-1 worker 발견 제안, S2-2 스킬 태그, S2-3 Coverage critic,
S2-4·S2-5 가설 원장·역할 재편. **worker 인스턴스 병렬화(호스트 레인·호스트당 동시 수·응답 오류 급증 시 자동 감속)는
이번 범위에서 제외** — 인스턴스는 지금처럼 1개 순차 실행을 유지한다(I4). 검토 시점이 오면 별도 섹션으로 다시 계획한다.

### S2-0 완료 기록 (2026-12-05)

결정: **SD1 = 일괄 상한 해제**(체크리스트 호출 포함, 제안안보다 넓게 — 사용자 선택), **SD2 = `max_explorations` 삭제**.
- `OllamaClient`·`ClaudeCliClient` 의 `max_calls_per_run` 검사를 제거했다. LLM 호출은 벽시계 타임아웃·Kill Switch·취소·재시도 횟수(`max_retries`)로만 제한된다.
- `max_calls_per_run`(settings.json)·`max_explorations`(예산)은 기본값·설정 화면·실행 생성 화면·CLI 옵션에서 삭제. 기존 설정 파일·저장된 실행 예산에 키가 남아 있어도 스키마가 받아 무시한다(호환용).
- 감사 이벤트 `llm_budget_exhausted` 는 상한이 없어졌으므로 만들지 않는다.
- 검증: 신규 `test_llm_no_call_cap.py`, 전체 446 테스트 통과(기존 445 + 1), 웹 `tsc --noEmit` 오류 없음. 실제 모델 실행으로는 미확인.

### S2-1 완료 기록 (2026-12-05)

SD3 은 제안 기본값대로 **planner `findings` 경로 유지**(둘 다 제안 가능, 중복은 G1 이 합침).
- `worker._WORKER_STEP_SCHEMA` 에 선택 항목 `finding`(`title·vuln_class·rationale·remediation·evidence_ids`, target_id 없음 — 대상은 작업의 자산으로 고정). 시스템 프롬프트에 "STEP_LOG 응답이 직접 보여줄 때만, 의심은 증거를 더 모아라" 문구 추가.
- `worker._propose_finding` → `explore._report_llm_finding(role="worker")`: 인용 id 가 이 작업 STEP_LOG 의 `evidence_id` 부분집합이 아니면 `llm_finding_rejected` 감사 기록 후 버림. 통과하면 기존 경로(`LLM_PROPOSED/NEEDS_REVIEW` → 교차 검증 모델 있으면 검증 → 사람 판정). 제안자 모델은 worker 모델로 기록.
- 단계 응답이 빈 tool(종료)과 함께 finding 을 내도 처리한다. 1단계(`worker_decide`)에는 finding 없음.
- 검증: 신규 `test_worker_finding.py` 2건(실존 증거 인용 기록 / 미실존 id 거부+감사), 전체 448 통과. 실제 모델 실행으로는 미확인(finding 을 실제로 내는지·남발하는지는 측정 1차에서 본다).

### S2-2 완료 기록 (2026-12-05)

- 마이그레이션 `0033_skill_vuln_classes.sql`: `agent_skills.vuln_classes text[] NOT NULL DEFAULT '{}'`(적용됨, 기존 행 영향 없음 — 빈 배열 = 항상 붙음).
- planner 제안 스키마에 선택 항목 `vuln_class`(signals 분류 + OTHER) 추가 → 의도(intent) payload 에 그대로 저장. worker 의 `worker_agent_system`·`worker_step_system` 프롬프트가 의도의 `vuln_class` 로 `prompts.skills_for(..., vuln_class)` 를 호출: 값이 있으면 그 태그 스킬 + 태그 없는 스킬만, 값이 없으면 전부(기존 동작).
- 관리 API `PUT /admin/skills/{name}` 에 `vuln_classes`(알 수 없는 분류는 422)와 목록 응답 포함. 웹 UI 입력란과 SKILL.md 가져오기 frontmatter 는 **미구현**(API·DB 로만 설정 가능).
- planner·analyst 등 다른 역할은 분류 정보가 없어 지금처럼 전부 붙는다.
- 검증: 신규 `test_skill_vuln_class.py`(필터 3경우), 전체 449 통과. 실제 모델이 `vuln_class` 를 적절히 채우는지는 미확인.

### S2-3 완료 기록 (2026-12-05)

SD4 는 제안 기본값대로 **실행당 최대 2회**(`coordinator.COVERAGE_REVIEWS_MAX`, 감사 이벤트 `coverage_review` 개수로 세므로 재개해도 유지).
- `coordinator._wait_for_wake`: 하트비트에도 새 작업이 없어 `NO_WORK` 를 내기 직전에 `_coverage_review` 를 부른다. 새 작업을 점유하면 루프가 계속되고, 없거나 상한이면 종전대로 종료.
- `explore.propose(ctx, critic=True)`: 일반 제안과 같은 스키마·같은 사전 판정(범위·등록 도구·증거 인용·차단 반복·정책) 경로를 그대로 쓰고, 프롬프트에 `CRITIC_NOTE` 와 커버리지 표(`reporting.coverage` + 자산별 도구 호출 수)를 더한다. 모델은 `run.verifier_model`(없으면 기본 모델). 인용할 증거가 없으면 모델을 부르지 않는다. 발견·질문 필드는 이 모드에서 무시. 의도 payload 에 `origin_review: coverage` 표시.
- 감사 이벤트 `coverage_review`(제안 수·채택 수·거부 사유·모델). LLM 목적 이름은 `coverage_review`.
- 검증: 신규 `test_coverage_critic.py` 3건(제안→작업·프롬프트 구성 / 증거 없으면 미호출 / 종료 직전 2회 상한), 전체 452 통과. 실제 모델로 critic 이 쓸모 있는 제안을 내는지는 미확인(측정 1차 대상).
- 제한: 하트비트(600초) 대기 뒤에야 작동한다(NO_WORK 판정 시점 그대로).

### S2-4 완료 기록 (2026-12-06)

- 마이그레이션 `0034_hypothesis_nodes.sql`: `exploration_nodes.kind` CHECK 에 `hypothesis` 추가(적용됨, 기존 행 영향 없음). 간선 관계는 기존 `spawns` 재사용.
- 새 모듈 `hypotheses.py`: `add`(OPEN 가설 + 자산 앵커 + 의도로 `spawns` 간선), `transition`(허용 전이 `OPEN→TESTING|INCONCLUSIVE`, `TESTING→SUPPORTED|REFUTED|INCONCLUSIVE`, `INCONCLUSIVE→TESTING` 만; SUPPORTED/REFUTED 는 이 실행에 실존하는 증거 id 인용 필수, 아니면 거부 + `hypothesis_transition_rejected` 감사; 전이 이력은 payload.history), `start_for_task`, `settle_after_task`.
- 연동: planner 제안에 `vuln_class` 가 있으면(S2-2) 수락 시 가설 자동 생성(Coverage critic 제안은 제외). worker 가 작업을 시작하면 TESTING, 끝나면 그 의도의 fact 증거를 인용한 발견이 있으면 SUPPORTED, 없으면 INCONCLUSIVE. **REFUTED 는 자동으로 내리지 않는다**(결정론적 반증 규칙 없음 — `transition` 으로 사람·검토 모델만).
- planner 컨텍스트에 `HYPOTHESES`(최근 20개, 상태·분류·진술, 읽기 전용) 추가 — 구조 변경 없이 효과를 보기 위한 단계(계획 그대로).
- 검증: 신규 `test_hypotheses.py` 2건(전이·증거 규칙 / 제안→가설→작업 정산), 전체 454 통과, 웹 `tsc` 오류 없음. 웹 UI 에 가설 표시는 없음. 실제 모델 효과는 측정 2차에서.

### S2-5 부분 완료 기록 (2026-12-06)

SD5(K=4)·SD6(기본 `classic`)·SD7(생각 모드는 프로파일 옵션)은 제안 기본값대로 진행했다.
- 설정 `agent_layout`(`config/workbench.json`, `classic`|`operator`, 기본 classic = 지금 동작). 마이그레이션 없음.
- operator 레이아웃의 동작 3가지:
  1. **제안마다 `vuln_class` 필수**(`explore._proposals_schema`) — 제안 1개 = 가설 1개로 원장(S2-4)에 남는다. 스키마 사본을 쓰므로 classic 은 변경 없음.
  2. **진척 기준 종료**(`worker.STAGNANT_STEPS=4`): 작업 안에서 이전 단계들과 내용(sha256)이 같은 응답만 연속 4단계 나오면 `stagnant` 로 작업을 닫는다. 단계 수 상한이 아니라 진척 기준이라 JD1(상한 없음)과 양립. 닫힌 작업의 가설은 S2-4 정산대로 INCONCLUSIVE.
  3. 발견 제안(S2-1)·가설 상태 갱신(S2-4)은 그대로.
- **생각 모드**: LLM 프로파일에 `think`(true/false) 옵션 추가(`schemas.LLM_PROFILE`, Ollama 요청의 `think` 로 전달, 없으면 모델 기본). 역할별로 다른 프로파일을 지정해 Strategist·Critic 켬 / Operator·Reviewer 끔을 구성한다. **구조화 출력(`format`)과 생각 모드가 DeepSeek-V4-Flash·Qwen3.6 에서 함께 안정적으로 동작하는지는 미확인**(장비 도착 후).
- **Dispatcher 구현(2026-12-09)**: `dispatcher.redispatch`(Python, LLM 없음) — operator 레이아웃에서 INCONCLUSIVE 가설을 원래 작업과 같은 도구·인자의 **새 작업**(Operator 단계 기록이 빈 새 컨텍스트, 우선순위 70, 키 `redispatch:<가설>:<n>`)으로 다시 배정. 가설당 `DISPATCH_MAX=1` 회(CLAUDE.md §6 무한 반복 금지), 정책 판정은 `planner._admit` 그대로, 감사 이벤트 `hypothesis_redispatched`. `planner.plan` 이 호출. 신규 `test_dispatcher.py` 2건. 실제 모델·벤치마크로 재배정이 도움이 되는지는 미확인(측정 2차).
- **미구현(계획 대비)**: ① (구현함 — 위) ② 별도 Strategist/Dispatcher 코드 분리(현재 Strategist = planner 프롬프트, Dispatcher = 기존 백로그 우선순위) ③ `lease_s` 기본값 재검토 ④ 웹 UI 설정 항목.
- 검증: 신규 `test_operator_layout.py` 6건(classic 은 정체로 안 끊김 / operator 4단계 정체 종료 / 새 응답이면 계속 / 스키마 필수 / think 전달·프로파일 스키마), 전체 460 통과. 실제 모델·벤치마크 비교(측정 2차)는 미수행 — 나빠지면 채택하지 않는다(S4).

### S0. 현재 구조 (코드로 확인함, HEAD `1d87628` 기준)

| 항목 | 현재 | 위치 |
|---|---|---|
| 역할 | goals, planner, worker, analyst(체크리스트), reporter, verifier | `explore.AGENT_ROLES`, `runs.py` |
| 인스턴스 | coordinator 가 worker 를 **1개 순차** 실행. 큐 점유는 이미 `FOR UPDATE SKIP LOCKED` | `coordinator.py`, `backlog.py:47` |
| 발견 제안 주체 | **planner 응답 스키마에만** `findings`(최대 3). worker 단계 스키마는 `tool·args·rationale` 뿐 — 원문을 본 worker 는 발견을 제안 못 함 | `explore.py:68`, `worker.py:43` |
| 교차 검증 | 실행당 `verifier_model` 1개, 같은 모델이면 거부. 표는 `finding_llm_votes`(추가 전용) | `explore.py:633~660`, `0030_llm_cross_check.sql` |
| 표↔호출 연결 | `record_llm_vote` 가 "같은 실행·같은 모델의 마지막 model_calls 행"으로 이어 붙임 — **순차 실행 전제**(주석에 명시) | `worker.py:498` |
| 스킬 | 역할에 걸린 활성 스킬을 **매 호출 전부** 붙임. 취약점 종류 구분 없음 | `prompts.skills_for`, `0017_agent_skills.sql` |
| 가설 기억 | 없음. 노드 종류는 `goal·intent·fact·question·finding` | `0001_initial.sql:102` |
| 종료 판단 | 큐가 비고 이벤트·하트비트 후에도 새 작업이 없으면 `NO_WORK` → 종료. 이 판단을 검토하는 주체 없음 | `coordinator.py` `_wait_for_wake` |
| **LLM 호출 상한 (결함)** | `max_calls_per_run`(settings 기본 200)을 **실행의 모든 model_calls** 로 세서 넘으면 `LLMError`. 자율 탐색에도 걸려 §5 "자율 탐색 하드 리밋 없음"과 어긋남. 다단계 루프(J)는 단계마다 1호출이라 이 상한이 실질 종료 사유가 될 수 있음 | `local_model.py:108`, `explore.py:179` |
| 기타 | 도구 예산 `max_tool_calls` 는 체크리스트 작업만(정상). `max_explorations` 는 설정·CLI 표시에만 있고 강제 코드 못 찾음(grep) | `worker.py:518`, `config.py:47`, `cli.py:285` |

LLM 호출 목적(purpose) 중 체크리스트 전용은 `analyst` 하나다. 나머지(`explore`, `decompose_goal`, `bootstrap_probe`,
`worker_decide`, `worker_step`, `llm_cross_check`, `report_polish`)는 자율 탐색·보고용이다.

### S0-ref. 다른 도구의 구조 (확인 수준 표기)

| 도구 | 구조 | 검증 | 안전 장치 | 확인 수준 |
|---|---|---|---|---|
| artex-global(`06b36d7`) | planner + **worker 여러 개 고루틴 동시 실행**. worker 는 의도 1개를 끝까지 하고 fact 를 기록, 새 방향은 만들지 않음. worker 도 `report_finding`(PoC 포함) 가능, 기록되면 planner 를 즉시 깨움 | LLM 프롬프트 규칙("실제로 재현한 것만") | 범위는 지시문 중심(평가 시 비판받음) | `agent/worker.go` 머리 주석·프롬프트 일부만 열람 |
| XBOW | 지속 coordinator + **수명이 짧은 solver 수천 개**(공격 표면 일부 × 버그 종류 1개, 고정 단계 후 새 solver 로 교체 — 틀린 가정을 물려받지 않게) | **발견과 검증 분리, 검증은 결정론적**. 비파괴 검증을 통과한 것만 보고 | 모든 행동을 실행 전 safety checker 가 검사, 네트워크 수준 범위 강제, 작업별로 모델 라우팅 | 벤더 블로그·2차 요약(CodeAnt). 내부 구현 미확인 |
| Xint(Theori) | 내부 구조 비공개 | "실제 환경에서 모든 발견 확인"(제품 페이지) | 인증 세션 기준 스캔, 허용/거부 목록, **초당 약 2요청 + 4xx/5xx 급증 시 자동 감속**, DML/DDL 차단, 타인 리소스는 읽기 전용, 즉시 중지 버튼 | 벤더 블로그. 구조 미확인 |

### S1. 목표 구조

| 역할 | 실행 주체 | 모델 | 권한 | 현재 대비 |
|---|---|---|---|---|
| Strategist | LLM | 에이전트 모델(생각 켬) | 공격 표면 분석 → 가설을 원장에 추가. 실행 권한 없음 | goals + planner 의 "넓게 보기" |
| Dispatcher | **Python** | — | 원장 우선순위·호스트 레인 가용성으로 가설 배정 | planner 의 작업 선택을 코드로 |
| Operator | LLM | 에이전트 모델(생각 끔, 온도 0) | 가설 1개를 다단계로 실행, 인용 증거로 **발견 제안·반박·결론 없음** 보고, 새 가설은 원장에만 | worker 확장 |
| 결정론적 검증기 | **Python** | — | 규칙 신호(현행). 시간 기반·권한 행렬 재전송·OOB 대조는 목표 구조상의 자리만 표시 — 구현은 이 섹션 범위 밖(별도 항목) | 현행 유지 |
| Reviewer | LLM | **검토 모델 1개(에이전트 모델과 다른 계열) — 사용자 확정** | LLM 발견마다 CONFIRMS/REFUTES/INSUFFICIENT | verifier 유지 |
| Coverage critic | LLM | 검토 모델 | 종료 직전 커버리지 표 → 빠진 가설 제안(일반 제안과 같은 정책 경로) | 신규 |
| Reporter / analyst | LLM | 검토 모델 | 문구·체크리스트 분석. 판정 관여 없음 | 유지 |

모델은 2개(Mac Studio 권장안: DeepSeek-V4-Flash 4비트 + Qwen3.6-27B Q8 — 프로파일·설정 문서는 별도 커밋)를 계속 상주시키고 요청마다
모델 이름으로 보낸다. 모델 교체 로딩 없음.

### S2. 단계별 변경 (각 단계 독립 커밋·독립 측정)

**S2-0. LLM 호출 상한 결함 수정** (선행 필수)
- `OllamaClient` 의 상한 검사를 **체크리스트 목적(`analyst`) 호출에만** 적용한다(SD1). 셈도 그 목적만 센다
  (`count_model_calls(run_id, purposes)`). 자율 탐색·검증·보고 호출은 벽시계 타임아웃·Kill Switch·취소로만 끝난다.
- 설정 키 `max_calls_per_run` 은 그대로 두되 뜻을 "체크리스트 LLM 호출 상한"으로 문서화(README·settings 주석).
- 상한 도달 시 지금처럼 `llm_error` 가 아니라 별도 감사 이벤트 `llm_budget_exhausted`(purpose 포함)를 남겨 종료 사유가
  보이게 한다.
- 테스트: 탐색 목적 호출 300회가 상한 200에 막히지 않음 / analyst 호출은 막힘 / 감사 이벤트 기록.
- `max_explorations` 미강제 건: 강제할지 설정에서 지울지 SD2 로 정한다.

**S2-1. Operator(worker) 발견 제안 권한**
- `_WORKER_STEP_SCHEMA` 에 선택 항목 `finding`(`vuln_class`, `title`, `rationale`, `remediation`, `evidence_ids` 최소 1).
- Python 검사: 인용 증거가 **이 작업의 STEP_LOG 에 있는 evidence_id** 인지. 아니면 버리고 감사 기록(H3 와 같은 원칙).
- 기록은 기존 `provisional=True` 경로 → Reviewer → `promote_llm_proposed`. 결정론적 신호가 이미 잡은 지점이면 중복 제거로
  합쳐짐(G1). planner 의 `findings` 경로는 SD3 에 따라 유지·축소.

**S2-2. 가설별 스킬 선택**
- 마이그레이션: `agent_skills.vuln_classes text[] DEFAULT '{}'` — 빈 배열 = 지금처럼 항상 붙음(하위 호환).
- intent payload 에 선택 항목 `vuln_class`(signals 분류 + OTHER). 값이 있으면 그 종류 태그가 붙은 스킬 + 태그 없는 스킬만 주입.
- `skill_usage` 집계는 그대로.

**S2-3. Coverage critic**
- `_wait_for_wake` 가 `NO_WORK` 를 내기 직전, 실행당 최대 SD4 회 검토 모델에 `reporting.coverage()` 표 + 시도 이력을 주고
  planner 제안과 **같은 스키마**(최대 3)를 받는다 → `planner._admit`·정책 사전판정 그대로. 새 작업이 생기면 루프 계속,
  없으면 종료. 감사 이벤트 `coverage_review`(제안 수·채택 수).
- 실행 권한 없음, 범위 밖 대상 제안은 기존 범위 검사에서 걸러짐.

**S2-4. 가설 원장**
- 마이그레이션: `exploration_nodes.kind` 에 `hypothesis` 추가. payload: `vuln_class`, `statement`, `target_id`, `basis_fact_ids`.
  state: `OPEN → TESTING → SUPPORTED | REFUTED | INCONCLUSIVE`.
- 상태 전이는 Python 함수 하나로만: SUPPORTED/REFUTED 는 존재하는 fact·evidence id 인용 필수, 아니면 거부(§9 원칙 확장).
  간선은 기존 `derived_from`·`supports`·`proves` 재사용(새 관계 없음).
- 처음에는 planner 가 열린 가설을 컨텍스트로 **읽기만** 한다(구조 변경 없이 효과 측정).

**S2-5. 역할 재편(Strategist + Dispatcher + Operator)**
- 설정 `agent_layout: "classic" | "operator"`(SD6). classic = 현재 동작.
- operator 모드: Strategist 가 가설 생성, Dispatcher 가 가설 1개 = 작업 1개로 배정, Operator 루프는 기존 `_continue_steps` 에
  원장 갱신·발견 제안을 더한 것.
- 정체 처리(SD5): "연속 K 단계 동안 새 증거·새 fact 가 없으면 가설을 INCONCLUSIVE 로 닫고, 필요하면 Dispatcher 가 **새
  컨텍스트로** 다시 배정". 단계 수 상한이 아니라 진척 기준 종료(JD1 의 '상한 없음'과 양립). XBOW 의 "solver 교체" 착안.
- 임대: 단계마다 갱신(현재와 동일), 생각 모드 호출로 길어지는 경우 대비 `lease_s` 기본값 재검토.
- 프로파일 `think` 옵션(SD7) — 역할별로 생각 모드 켜고 끄기.

### S-결정. 구현 전 사용자 확인 필요

| ID | 질문 | 제안 기본값 |
|---|---|---|
| SD1 | LLM 호출 상한을 어디에 적용할지 | **체크리스트 목적 호출에만**. 자율 탐색은 벽시계·Kill Switch·취소로만 종료(§5) |
| SD2 | `max_explorations`(강제 코드 없음) | 설정·표시에서 삭제(자율 탐색 하드 리밋 없음 원칙과 일치) |
| SD3 | planner 의 `findings` 경로 | S2-1 측정 전까지 **유지**(둘 다 제안 가능, 중복은 G1 이 합침). 측정 후 축소 여부 재결정 |
| SD4 | Coverage critic 호출 횟수 | 실행당 최대 2회(종료 판단 1회당 1회) |
| SD5 | Operator 정체 기준 K | K=4 (연속 4단계 새 증거·fact 없음 → INCONCLUSIVE) |
| SD6 | `agent_layout` 기본값 | `classic`. 벤치마크에서 operator 가 같은 모델 기준으로 나을 때만 기본값 변경 |
| SD7 | 생각 모드 | Strategist·Critic 켬, Operator·Reviewer 끔(속도·형식 안정) |
| SD8 | Reviewer 구성 | **검토 모델 1개, 에이전트 모델과 다른 계열 — 사용자 확정(2026-12-03)**. 다중 심사·투표는 하지 않음 |

### S3. 가드레일 대조 (CLAUDE.md §8·§9)

| 원칙 | 변경 후 |
|---|---|
| 모든 도구 호출 단일 정책 경로 | 유지. Operator·Strategist 제안·Critic 제안 모두 실행은 `policy.decide` 경유 |
| LLM 은 신뢰 불가 계획 생성기 | Strategist·Critic·Operator 의 새 가설은 원장 기록일 뿐 실행 권한 없음 |
| LLM 단독 확정 금지 | 유지. Operator 제안 → 다른 계열 Reviewer 동의 또는 규칙 신호, 최종은 사람 |
| 증거 없는 결론 금지 | 가설 상태 전이·발견 제안 모두 실재 증거 id 를 Python 이 확인 |
| 자율 탐색 하드 리밋 없음 | S2-0 으로 실제 일치. 종료는 벽시계·Kill Switch·취소·유효 작업 없음·진척 없음(가설 단위) |
| 승인 불명확 시 거부 | 변경 없음 |

### S4. 검증 계획

- 단계마다 단위 테스트(목적별 상한, 증거 인용 검사, 스킬 태그 필터, critic 경로가 정책 사전판정을 거치는지, 원장 상태 전이 거부,
  operator 레이아웃의 정체(K단계) 종료와 재배정).
- 효과 측정: 같은 모델·같은 대상·같은 시간 예산으로 `classic` / `classic+S2-1~3` / `classic+S2-1~4` / `operator` 비교.
  지표: 확정 발견 수, 오탐 수(사람 판정 기준), 커버리지(자산별 시도 비율), 종료 사유, 실행 시간, LLM 호출 수.
  대상: 로컬 취약 앱 + 정제된 XBOW validation benchmark 부분집합(웹 20~30개).
- **나빠지는 단계는 채택하지 않는다**(설정으로 끌 수 있게 만드는 이유).

### S5. 작업 순서

| 순서 | 작업 | 마이그레이션 |
|---|---|---|
| 0 | S2-0 LLM 상한 수정(+SD2) | — |
| 1 | S2-1 Operator 발견 제안 | — |
| 2 | S2-2 스킬 태그 | `agent_skills.vuln_classes` |
| 3 | S2-3 Coverage critic | — |
| 4 | 측정 1차(classic vs 1~3) | — |
| 5 | S2-4 가설 원장(읽기 전용 반영) | `exploration_nodes.kind` 에 `hypothesis` |
| 6 | S2-5 operator 레이아웃(+`think` 옵션) | — |
| 7 | 측정 2차 | — |

### S6. 미확인·제한

- XBOW·Xint 구조는 벤더 공개 자료·2차 요약 기준. artex-global 은 worker 머리 주석·프롬프트 일부만 열람, 로컬 artex 미확인.
- 측정 하네스는 `scripts/bench.py` 로 만들었다(아래 S7). 측정 대상·모델이 아직 없어 **측정 자체는 미수행**.
- 에이전트 모델(DeepSeek-V4-Flash)의 Ollama 구조화 출력 안정성은 장비 도착 전 미검증.


### S7. 측정 준비 기록 (2026-12-06)

- 구성 스위치(설정 `config/workbench.json`, 기본값 = 전부 켜짐 = 현재 동작): `coverage_reviews_max`(S2-3, 0=끔), `worker_findings`(S2-1, 끄면 스키마·프롬프트에서 finding 제거), `hypotheses`(S2-4, 끄면 원장 생성·planner 표시 없음), `agent_layout`(S2-5). S2-2(스킬 태그)는 데이터 설정이라 스위치 없음.
- `scripts/bench.py`: 구성 4개(`classic0` 전부 끔 / `s1_3` S2-1~3 / `s1_4` +가설 원장 / `operator`)를 같은 대상·같은 모델·같은 벽시계 예산으로 차례로 실행하고 지표(종료 사유·시간·도구/LLM 호출·증거 수·자산 접촉 비율·발견 검증/상태별 개수·가설 상태·작업 종료 사유·critic 횟수)를 표와 `data/bench/<시각>.json` 으로 남긴다. `--truth` 로 알려진 취약점 목록을 주면 재현율과 '알려진 목록에 안 맞는 발견 수(오탐 후보)'를 계산한다. 오탐 판정은 사람이 한다.
- 검증: `test_bench_harness.py`(스위치가 Config 필드 / 점수 계산), 그리고 실제 스모크 1회 — qwen2.5:7b·대상 `baseline-demo`(**대상 서버 미기동**, 도구는 연결 실패)·예산 60초로 `classic0`·`operator` 가 끝까지 돌아 표가 나옴(operator 는 가설 4개 생성 확인). 이 스모크는 성능 측정이 아니다.
- **측정을 시작하려면 필요한 것**: ① 취약한 대상 기동(baseline-demo = Docker Desktop 필요, 또는 XBOW 벤치마크 부분집합) + 알려진 취약점 목록(truth) ② 에이전트 모델(계획상 60~80B급, 지금 PC 에는 qwen2.5:7b 뿐 — 7B 로는 구성 간 차이보다 모델 한계가 지표를 지배할 가능성이 큼) ③ 구성당 시간 예산 결정. 같은 구성을 여러 번 돌려 분산을 보는 것도 필요(LLM 실행은 매번 다르다).
---

## U. 시간 기반·블라인드(OOB) 신호 (2026-12-06, 평가 후속, TD1~TD3 확정, 구현 완료 — OOB 는 실제 도구 미검증)

사용자 결정: **TD1 = 시간 기반 + OOB 상관 둘 다**, **TD2 = 대조가 있으면 규칙 확정, 없으면 NEEDS_REVIEW**, **TD3 = 15초 초과 지연 페이로드는 실행 거부**.

- **시간 기반**(`audit.signals`): 요청 인자에서 지연 페이로드를 뽑는다 — SQLI `SLEEP(n)`·`pg_sleep(n)`·`WAITFOR DELAY 'h:m:s'`, CMDI `; sleep n`·`$(sleep n)`·백틱(URL 인코딩도 해석). 응답 시간은 이미 있는 `tool_invocations.started_at/ended_at` 에서 읽는다(추가 요청 없음). 판정 `verify_time_delay`: 응답 시간이 선언 지연의 80% 이상이고, 같은 지점 대조(페이로드 없는 같은 메서드·경로 응답 = 지연 0, 또는 같은 지점의 더 짧은 지연 요청)보다 (지연 차이)의 80% 이상 길어야 일치. 대조도 느리면(서버가 원래 느림) 불일치. 대조가 하나도 없으면 일치하되 **약함**.
  - 강함(대조 통과) → `RULE_CONFIRMED`/`CANDIDATE`(기존 규칙 신호와 같은 취급). 약함 → 새 검증 값 **`RULE_SUSPECTED`/`NEEDS_REVIEW`**(마이그레이션 `0035_rule_suspected.sql`, UI 라벨 "자동 단서(대조 부족, 검토 필요)").
- **정책 상한**(TD3): `policy.decide` 가 지연 15초 초과 페이로드를 `DENY`(사유 기록). 신호 인식도 같은 상한(`signals.TIME_MAX_S`).
- **OOB 상관**(`worker._check_oob`): `oob.poll` 결과에 이 실행의 `oob.new_payload` 고유 토큰이 나타나고, 그 토큰을 인자에 담아 보낸 요청 증거가 있으면 `RULE_CONFIRMED`. 분류는 페이로드 패턴이 있으면 그것, 없으면 SSRF(서버가 외부 콜백 주소로 접속). 인용 증거 3개(요청·poll·페이로드 생성)를 finding 에 연결. 토큰은 우리만 알아서 우연한 일치는 없다.
- 호출 위치: `_promote_exploration_finding` — 도구가 `oob.poll` 이면 OOB, 이어서 시간 신호, 그다음 기존 불린 차등·오류 기반 신호.
- 검증: 신규 `test_time_oob_signals.py` 9건(파싱·키·판정 표, 대조 있음→확정 / 없음→검토 / 대조도 느림→없음, 정책 상한, OOB 토큰 일치→확정 / 불일치→없음), 전체 474 통과, 웹 `tsc` 오류 없음. 가짜 도구·짧은 지연(1초)으로만 확인.
- **미검증·제한**: 실제 취약한 대상에서의 시간 신호, 실제 interactsh 출력 형식(토큰이 poll JSON 에 그대로 나온다는 가정 — 실제 설치 후 확인 필요), 네트워크 지터가 큰 환경에서의 80% 기준 적합성, LLM 이 지연 페이로드를 실제로 제안하는지(프롬프트 변경 없음). 시간 기반 확정은 대조 응답이 기존 증거에 있어야 강해진다 — 대조를 일부러 먼저 수집하게 하는 로직은 없음. 분 단위 이상의 WAITFOR, `BENCHMARK`, `ping -c` 류 지연은 인식하지 않음.

## T. Mac Studio 로컬 LLM 구성 (2026-12-04 기록, **추후 작업 예정** — 장비 도착 후 착수)

대상 장비: Mac Studio M5 Ultra(36코어 CPU·80코어 GPU, 메모리 256GB, 대역폭 1.2TB/s), SSD 2TB. 2026-12-02 대화에서 구성안을
설계하고 코드·설정 초안을 만들었으나, 장비가 없어 실제 검증을 못 했으므로 **저장소에는 반영하지 않고 계획으로만 남긴다**.
착수 시 아래 내용을 다시 구현·검증한다.

### T1. 권장 모델 배정 (구성 A)

| 역할 | 모델 | 메모리(대략) |
|---|---|---|
| planner·goals·worker(섹션 S 의 Strategist·Operator) | DeepSeek-V4-Flash-0731 4비트 GGUF(`hf.co/unsloth/DeepSeek-V4-Flash-0731-GGUF:UD-Q4_K_XL`) | 약 165GB |
| verifier(Reviewer)·analyst·reporter·Coverage critic | Qwen3.6-27B Q8(`qwen3.6:27b-q8_0`) — **다른 계열**(섹션 S SD8) | 약 30GB |

- 두 모델 동시 상주(약 195GB), 요청마다 모델 이름으로 보내므로 교체 로딩 없음.
- 구성 B(A 가 느리거나 구조화 출력이 불안정할 때): 역할을 뒤집어 작업은 Qwen, 검증은 DeepSeek.
- 고르지 않음: GLM-5.2(753B, 256GB 에선 2비트만), Kimi K3(과대), Qwen3.7(가중치 비공개).
- 주의: Ollama 공식 라이브러리의 `deepseek-v4-flash` 는 클라우드 태그뿐 — 로컬은 HF GGUF 를 받는다(GGUF 엔진, Ollama 0.31.1 이상).
  이 모델은 환각률이 높다는 공개 평가가 있어 Reviewer 를 같은 모델로 두면 안 된다.

### T2. 코드 변경 (초안 작성·단위 테스트까지 했으나 미커밋)

| 변경 | 내용 |
|---|---|
| 프로파일 선택 옵션 | `llm_profiles.json`·`settings.json` `ollama` 블록에 `num_ctx`(≥512), `temperature`(0~2), `keep_alive`(`-1`·`0`·`30m` 등) 허용. 없으면 기존과 같은 요청(temperature 0). 지금은 `num_ctx` 를 보내지 않아 Ollama 기본 컨텍스트로 프롬프트 앞부분이 잘릴 수 있음 |
| Ollama 클라우드 모델 차단 | `이름:cloud`, `이름:xxx-cloud` 태그는 로컬 주소로 불러도 프롬프트가 외부로 나감 → `external_api.enabled=false` 면 `ConfigError`. 루프백 주소 검사만으로는 막히지 않는 **가드레일 구멍** — 장비와 무관하게 먼저 넣을 가치가 있음 |
| `think` 옵션 | 역할별 생각 모드 켜고 끄기(섹션 S SD7) — 미작성 |
| 테스트 | 기본 요청 불변, 옵션 전달, 숫자 `keep_alive` 를 숫자로 전송, 클라우드 태그 판별·거부·허용, 스키마 검증 |

### T3. 설정·설치

- 프로파일 예시 4개: `ms-dsv4-agent`(num_ctx 65536, temp 0.2), `ms-dsv4-worker`(temp 0), `ms-qwen27-verify`, `ms-qwen27-fast`
  (num_ctx 32768). `max_response_bytes` 1MB(생각 내용 포함 대비). 당시 `max_calls_per_run` 100000 은 상한 결함 우회였으나
  **섹션 S2-0 이 구현되면 불필요**.
- macOS: `sudo sysctl iogpu.wired_limit_mb=237568`(232GiB, 재부팅 시 초기화), Ollama 환경 변수 `OLLAMA_HOST=127.0.0.1:11434`,
  `OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_NUM_PARALLEL=1`(병렬화 범위 제외 — 섹션 S), `OLLAMA_CONTEXT_LENGTH=32768`,
  `OLLAMA_FLASH_ATTENTION=1`. 설치 스크립트(`scripts/macstudio-llm-setup.sh`)와 안내 문서(`docs/MAC_STUDIO_LLM.md`)로 정리 예정.
- 실행 예: `run create ... --llm-profile ms-dsv4-agent --agent-model planner=ms-dsv4-agent --agent-model goals=ms-dsv4-agent
  --agent-model worker=ms-dsv4-worker --agent-model analyst=ms-qwen27-fast --agent-model reporter=ms-qwen27-fast --verifier ms-qwen27-verify`.

### T4. 장비 도착 후 검증 절차

1. `ollama ps` 에서 두 모델이 동시에 `100% GPU` 로 상주하는지, 메모리 압력 녹색인지.
2. 프로파일별 구조화 출력 20회 → 스키마 실패율. 10% 초과면 구성 B.
3. 로컬 취약 앱 1회 진단 → `model_calls.duration_ms`(교체 로딩 의심 구간 포함)·토큰 수·종료 사유.
4. 같은 대상을 구성 A·B·기존 7B 로 비교(발견·오탐·커버리지) → T1 갱신.

### T5. 순서

섹션 S 의 S2-0(상한 수정) → T2 의 클라우드 모델 차단·프로파일 옵션(장비 불필요, 먼저 가능) → 장비 도착 → T3 설치 → T4 검증.

## V. 에이전트 상태 캐릭터 에셋(부) (2026-12-07 기록, **에셋만 커밋 — UI 연동 미착수**)

웹 UI 에서 각 에이전트의 동작·상태를 픽셀 캐릭터 애니메이션으로 보여 주기 위한 에셋. 디자인 캔버스(claude.ai 디자인
아티팩트 "에이전트 캐릭터 디자인 시안")에서 시안을 거쳐 확정했고, 산출물과 생성 스크립트를 저장소에 넣었다.

### V1. 커밋한 것

| 경로 | 내용 |
|---|---|
| `web/public/agents/boo/sprites/` | 에이전트×상태 46개 가로 스트립(512×512 × 16프레임, 8fps, 2초 반복, 투명 배경), 약 42MB |
| `web/public/agents/boo/avatars/` | 정지 아바타 8개 + 기본 캐릭터(`base.png`), 512×512 |
| `web/public/agents/boo/manifest.json` | 에이전트 → 상태 → `{sprite, label, source}`(`source` = 대응 코드 상태값) |
| `tools/boo/` | 생성 스크립트(Python: numpy·Pillow·scipy)와 원본 에셋. 저장소 사본으로 worker 8개 상태를 다시 만들어 커밋본과 픽셀 단위 일치 확인 |

### V2. 디자인 결정

- 기본 캐릭터 외형(실루엣·외곽선·흰자·장갑)은 바꾸지 않는다. 에이전트별로 몸통·눈동자 색, 모자, 도구, 안경만 다르다.
  Coordinator=기본 민트(소품 없음), Planner=라벤더+안경+종이, Explorer=피치+손전등, Worker=하늘+안전모+스패너,
  Verifier=핑크+돋보기, Policy Engine=빨강+남색 눈동자+대칭 도끼눈, Evidence=풀색+카메라, Reporter=노랑+연필.
- 움직임은 회전·확대·늘이기 없이 정수 픽셀 이동과 칸 단위 교체만 쓴다(디자인 깨짐 방지): 몸 상하 부유, 손이 늦게 따라오기,
  흰자 안 눈동자 이동, 표정(졸린 눈·깜빡임·슬픈 눈·도끼눈·X 눈), 말풍선 아이콘(로딩 점·새로고침 회전·🚫·✕·✓·?·!).
- 치맛자락 흔들림은 여러 방식(톱니 교체·밑단 슬라이드)을 시도했으나 부자연스러워 **제외**(원래 밑단 고정).
- 완료 상태는 기본 표정 + ✓ 만(반짝임 없음). 승인 대기는 정면 응시.

### V3. 에이전트별 상태 매핑 (manifest `source`)

| 캐릭터 | 대응 코드 | 상태 |
|---|---|---|
| Coordinator | coordinator.py, `runs.status` | IDLE(CREATED·PAUSED·대기), PLANNING(재계획), DONE(COMPLETED), FAILED(FAILED), KILLED(CANCELLED·stop_file) |
| Planner | LLM 역할 `planner` | IDLE, PLANNING, DONE, FAILED, KILLED |
| Explorer | LLM 역할 `analyst`·`goals`, explore.py | IDLE, PLANNING, FINDING_CANDIDATE(findings CANDIDATE), DONE, FAILED, KILLED |
| Worker | worker.py, `backlog_items` | IDLE(PENDING·READY), TOOL_CALL(RUNNING), AWAITING_APPROVAL(ALLOW_WITH_APPROVAL·NEEDS_SCOPE_CONFIRMATION), POLICY_BLOCKED(BLOCKED·DENY), RETRY(retry_item), DONE(SUCCEEDED), FAILED, KILLED |
| Verifier | LLM 교차검증 `stage=verifier`, finding 검토 | IDLE, PLANNING(교차검증 중), AWAITING_APPROVAL(NEEDS_REVIEW), DONE(verdict 기록), FAILED(ERROR), KILLED |
| Policy Engine | `policy.decide` | IDLE, DONE(ALLOW), AWAITING_APPROVAL, POLICY_BLOCKED(DENY), KILLED(stop_file) |
| Evidence | evidence.py | IDLE, TOOL_CALL(저장 중), DONE(경로·SHA-256 기록), FAILED(verify 불일치), KILLED |
| Reporter | LLM 역할 `reporter`, reporting.py | IDLE, PLANNING(초안 작성), AWAITING_APPROVAL(초안·승인 전), DONE, FAILED, KILLED |

원칙: 애니메이션은 DB 에 기록된 실제 상태가 바뀔 때만 전환. FINDING_CANDIDATE 는 확정 취약점이 아니고 DONE 은 모든 영역 검증 완료가 아니다(§3·§9).

### V4. 미확인·제한

- **UI 연동은 하지 않았다** — 어느 화면(진단 상세·에이전트 설정 등)에 어떤 크기로 붙일지, 상태를 어떤 API·폴링/이벤트로 받을지 미정.
- Explorer=`analyst`·`goals`, Verifier=교차검증 단계 대응과 각 상태의 정확한 전환 시점(예: "PLANNING" 을 `model_calls` 진행으로
  볼지)은 테이블·함수 이름으로 추정한 것 — 함수 동작을 모두 읽어 확인하지 않음. LLM 호출 "진행 중"은 현재 DB 에 기록되지 않아
  (`model_calls` 는 완료 후 기록) 별도 신호가 필요할 수 있다.
- 스프라이트 용량이 커서(약 42MB) 화면에 쓰는 크기에 맞춘 축소본(256·128) 또는 WebP 변환을 연동 시 검토.
- 브라우저별 재생·`prefers-reduced-motion` 대응은 연동 시 확인.

### V5. 다음 단계

V4 의 상태 신호 확정(특히 LLM 호출 진행 표시) → 진단 상세 화면에 에이전트 상태 패널(아바타 + 상태 스프라이트) 시안 → 연동·검증.

### V6. 에이전트 화면 구현·구조 확인 (2026-12-08)

`/agents` 화면(`web/src/app/(main)/agents/page.tsx`)과 상태 API(`GET /api/runs/{id}/agent-status`, DB 기록만 읽음)를 추가했다. **역할 구성은 섹션 S1(목표 구조)**:
Strategist·Dispatcher·Operator·결정론적 검증기·Reviewer·Coverage critic·Reporter/analyst + 인프라(Coordinator·Policy·Evidence). 캐릭터 대응: Strategist=planner, Operator=worker,
Reviewer=verifier, Reporter/analyst=reporter(에셋 8종 중 explorer 는 미사용). **캐릭터 = LLM 역할만**(Strategist·Operator·Coverage critic·Reviewer·Reporter/analyst — Coverage critic 은 Policy 그림 재사용, 사용자 결정 2026-12-08; Policy 에 없는 FAILED 상태는 IDLE 그림으로 대체). **LLM 이 아닌 Python 코드·함수는 이름 상자**(Coordinator·Policy·Evidence·결정론적 검증기, 미구현 Dispatcher 는 점선). 에셋 중 coordinator·evidence·explorer 캐릭터는 화면에서 쓰지 않는다.
소스로 확인한 호출 관계: Coordinator(`run_loop`)→Planner(`planner.plan`)·Worker(`worker.execute`); Planner 는 제안 후 `policy.decide` 로 READY/BLOCKED 만 정함; Worker 는 도구 호출 직전마다 Policy 를 거쳐
Evidence 에 저장; 증거·사실 변경은 `change_events` 로 Coordinator 를 깨움; LLM 발견(planner·worker 제안)은 Reviewer(`explore.verify_llm_finding`, 다른 모델)가 교차 검증; Reporter 는 DB 로 초안 생성.
상태 판정은 `model_calls.purpose`(코드 확인: explore·decompose_goal·bootstrap_probe / worker_decide·worker_step / llm_cross_check / coverage_review / report_polish·analyze:*)와 backlog·findings·evidence 기록.
미확인: LLM 호출 '진행 중' 신호(완료 후 30초만 DONE), 화면의 실제 렌더링.
