# 업그레이드 계획서

이 문서는 **앞으로 할 일**만 적는다. 끝난 작업의 상세 기록은 `git log` 와 맨 아래 **부록 A(완료 섹션 색인)** 에 있다.
코드 주석의 `UPGRADE_PLAN.md <문자>`(예: `J`, `G1`, `S2-4`) 참조는 부록 A 에서 찾는다. 새 항목은 W·X·Y·Z 로 시작하고,
목표 아키텍처(계층 책임·불변식)는 §AR 에 있다. **판단 기준 장비는 Mac Studio(§0-2·T)** 다 — 7B 기준으로 세운 판단은 §0-2 로 다시 본다.

작업 절차는 CLAUDE.md §14(조사 → 비교 → 최소 수정 계획 → 점진적 구현), 검증·보고는 §15·§16 을 따른다.
항목마다 착수 전에 결정 표(§5)의 해당 줄을 사용자에게 확인한다.

---

## 0. 기준

| 대상 | 커밋 | 확인 수준 |
|---|---|---|
| 이 저장소 | `fa44b33`, 재확인 `025a5ab` (2026-12-09) | 코어 모듈(coordinator·planner·explore·worker·policy·http_tool·local_model·traces·dispatcher) 코드 확인. §AR 작성 때 도구 레지스트리(`runs.registry`)·MCP 등록(`admin_mcp`)·`agent_profiles`·`custom_agents`·`tool_invocations` 스키마 추가 확인. 웹 UI 는 폴링 주기만 확인 |
| artex-global | `06b36d7` | `server/engine.go`(planner/worker 루프), `agent/planner.go`·`worker.go`·`compaction.go`·`coldgraph.go`·`tools.go`, `guard/`, `intercept/`, `llmpool/` 코드 확인. 에이전트 런타임 `norma` SDK 는 외부 모듈이라 미확인 |
| CyberStrike | `1c088ae3` | `packages/cyberstrike/src` 의 `agent/agent.ts`, `inspection/`(dispatcher·web-router·verification·impact-oracle), `replay/governor.ts`, `session/stuck/`·`compaction.ts`, `tool/lazy-registry.ts`·`skill.ts`·`scope-check.ts` 코드 확인. WSTG 전문가 프롬프트 본문·Vortex 규칙 엔진 내부는 미확인 |
| norma (artex 의 에이전트 SDK) | `d79faab` | README·`compaction/compaction.go` 확인. Go, **Apache-2.0**. 멀티턴 tool-calling 루프, 압축 3단계(MicroCompact·AutoCompact·Reactive), 훅, transcript·Resume, memory, skill. 나머지 패키지 본문은 미확인 |

- 세 프로젝트 모두 **공개 벤치마크 수치가 없다**. 아래 비교는 코드 구조에서 추론한 처리량·LLM 호출 효율·오탐 통제 능력이며 측정값이 아니다. 실측은 §6(`scripts/bench.py`)으로 한다.
- 두 레퍼런스 모두 **AGPL-3.0**. 코드를 옮기지 않고 책임·입출력·상태만 보고 재구현한다(CLAUDE.md §4-1).

### 0-1. 한눈 비교

| 항목 | 이 저장소 | artex-global | CyberStrike |
|---|---|---|---|
| 실행 | coordinator 1개가 계획 → 작업 1건 → 계획을 **직렬** 반복 | 작업마다 planner 루프 1 + worker 루프 N(기본 3) 동시 | 결정론 디스패처가 전문가 3개 병렬 + 결정론 러너 상시 |
| LLM 호출 | Ollama `format`(JSON schema) 단발 호출. 단계마다 프롬프트 전체 재조립 | SDK 네이티브 tool-calling 멀티턴. 상황 정보는 user 턴, system 고정(캐시) | 네이티브 tool-calling 멀티턴 + 프롬프트 캐시 + 도구·스킬 lazy load |
| LLM 을 부르는 곳 | 모든 탐색 결정(계획·1단계 재판단·매 단계) | 모든 결정(planner·worker) | **신호가 생긴 엔드포인트만**. 수동 탐지·지문·프로브 판정은 코드 |
| 탐지 | `audit/signals.py` 정규식·불린 차분·시간·OOB 대조 | worker 판단 | Vortex 규칙/지문 약 650 + 결정론 프로브 15클래스 |
| 검증 | 실존 증거 인용 + 다른 모델 교차 투표 + 사람 | worker 판단 + 별도 재검증 에이전트 | 재전송 토큰 없이는 triaged 불가 + 클래스별 영향 판정(강등) |
| 컨텍스트 | facts 최근 5·발췌 600바이트, 압축 없음 | SDK 압축 + 그래프 cold-digest + 공유 todolist | prune/compaction + lazy 도구·스킬 |
| 안전 통제 | **단일 `policy.decide()` 경로, 실패 시 거부, 인자 해시 결합 승인** | Bash `ModeBypass`, LLM 심사 실패 시 허용 | 권한 기본 `"*": "allow"`, `scope_check` 는 참고용 |

결론: 안전 통제는 이 저장소가 가장 강하다(유지). 처리량·LLM 효율·정밀도는 CyberStrike 가 구조적으로 앞서고, 다단계 체인 자율성은
artex 가 앞선다. 차이의 핵심은 모델 크기가 아니라 **"LLM 이 하지 않아도 되는 일을 LLM 에게 시키는 구조"** 다.

### 0-2. Mac Studio 기준 전제 (2026-12-09 조사, 웹 자료 — 장비 실측 전)

| 항목 | 내용 | 계획에 미치는 영향 |
|---|---|---|
| DeepSeek-V4-Flash | MoE 284B(0731 정식판 304B 표기도 있음), 토큰당 활성 13B, 컨텍스트 1M. V3.2 대비 KV 캐시 메모리 약 90% 감소(하이브리드 압축 어텐션). 함수 호출·구조화 출력 지원 | 긴 컨텍스트·LLM 슬롯 2개를 메모리상 감당할 여지. 실행 루프는 네이티브 tool-calling 가능(X17) |
| Qwen3.6-27B | 밀집 27B, 네이티브 262,144 토큰, tool calling. 사고 모드 품질 유지에 128K 이상 컨텍스트 권장 | T3 의 32K 프로파일은 너무 작음. 밀집 모델이라 Q8 decode 가 V4 Flash 보다 빠르지 않을 가능성(추정) |
| 속도(공개 측정, **M3 Ultra**) | V4 Flash q4·ds4 엔진: 약 1.2만 토큰 프롬프트에서 prefill 약 449 t/s, decode 약 27 t/s. MLX 양자화본: prefill 약 75 t/s, decode 약 22 t/s. **M5 Ultra 수치는 없음 — T4 에서 실측** | 3만 토큰 프롬프트 캐시 미적중 ≈ 1분, 1천 토큰 생성 ≈ 35~45초. **호출 수와 캐시 적중률이 처리량을 결정**(X1·X2·X15·X16) |
| 런타임 성숙도 | llama.cpp 가 V4 에서 프롬프트 캐싱 오류로 2턴째부터 깨진 출력을 낸 적이 있음(최신판에서 수정). 일부 0731 GGUF 는 ds4/DwarfStar 엔진 전용(llama.cpp·Ollama 로드 불가). mlx-lm 은 V4 어텐션(CSA·HCA) 미구현 상태였음 | 런타임 교체 가능 구조 필요(X15). T4 에 멀티턴 회귀 시험 추가 |
| 메모리 | 165GB + 30GB = 약 195GB / wired 한도 232GiB → KV·임베딩·기타 약 35GB | 슬롯 수·컨텍스트·추가 모델(임베딩·소형 MoE)을 이 안에서 배분 |

7B 기준 대비 바뀌는 판단: ① 출력 형식 — 판정·제안은 스키마 강제 유지, 실행 루프는 네이티브 tool-calling 허용 ② 컨텍스트 관리 — 넘침 방지가
아니라 **prefill 지연 예산** 기준 ③ 병렬화 — 도구 실행 병렬과 LLM 호출 병렬을 분리 ④ 지식 주입 — 지시 순응이 아니라 지연 비용 때문에 검색해서 골라 넣음.

출처: Raschka LLM Architecture Gallery(DeepSeek V4-Flash), NVIDIA 기술 블로그(DeepSeek V4), Hugging Face 모델 카드(Qwen/Qwen3.6-27B,
unsloth/DeepSeek-V4-Flash-GGUF 토론 #6, Deviad/DeepSeek-V4-Flash-MLX-Q4Q8), antirez/ds4 벤치 표, ml-explore/mlx-lm 이슈 #1281.

---

## W. 수정 필수 (결함)

동작이 의도와 다르거나 결과 품질·데이터 격리를 해치는 것. 다른 작업보다 먼저 한다. 줄 번호는 `fa44b33` 기준.

| ID | 위치 | 문제 | 수정 |
|---|---|---|---|
| W2 | `worker.py:1046` `_explore_step` | 발췌가 `out.data[:600]` 인데 `http.request` 출력은 상태줄+**헤더**+본문 순서다. 헤더만으로 600바이트가 거의 차서 **planner·worker 가 응답 본문을 못 본다**. FACTS(`explore._context`)도 같은 발췌를 쓴다 | 도구별 발췌 함수: HTTP 는 상태줄 + 선택 헤더(Content-Type·Location·Server·Set-Cookie 이름만) + 본문 앞부분을 예산 분리해 구성. 그 밖의 도구는 지금처럼. **X14(결과 정규화)에서 같이 처리** |
| W4 | `explore.py:359` `_context` → `traces.search_all_worker_traces(status="FAILED", exclude_run=run_id)` | PAST_FAILURES 가 **다른 실행(다른 회사·다른 대상)의 도구 인자**를 프롬프트에 넣는다. 그 프롬프트는 `model_calls.request_text` 로 **이번 실행 기록**에 저장된다. 회사 격리(마이그레이션 0015) 취지와 충돌하고, 무관한 대상이라 노이즈다 | 기본은 같은 실행만. 다른 실행을 쓰려면 같은 `company` + 같은 자산으로 제한하는 설정을 따로 둔다 |
| W5 | `explore.py:338-345` `_context` 의 `tried` | ALREADY_TRIED 가 `UNION ALL` 3개를 **한도 없이** 넣는다. 실행이 길면 가장 덜 중요한 블록이 컨텍스트를 채운다(W1 과 겹치면 앞부분 잘림) | 대상별 `(tool, worker._near_key)` 로 접어 횟수·마지막 결과만, 원문은 최근 N개 |
| W8 | `policy.py:101` vs `http_tool._send` | 제외 목록이 있을 때 `policy.decide` 는 `getaddrinfo` 로 해석한 주소를 검사하지만, 실제 연결은 urllib 가 **다시 해석**한다. TTL 이 짧은 이름이면 판정과 연결 사이에 다른 주소(제외 주소)로 붙을 수 있다(§8-9 재검증 취지) | `http.request` 는 판정 때 해석한 주소로 직접 연결(Host 헤더·SNI 유지). 업스트림 프록시를 쓰면 프록시가 해석하므로 그 경우의 한계를 README 에 명시. 외부 도구(nmap 등)는 해석된 IP 를 인자로 넘김 |
| W9 | `worker.py:522` `record_llm_vote` | "같은 실행·같은 모델의 마지막 `model_calls` 행"에 투표를 붙인다 — **순차 실행 전제**. 병렬화(X3) 하면 다른 호출에 잘못 연결된다 | `structured_chat` 이 기록한 `model_calls.id` 를 반환하고 호출자가 명시 전달. X3 보다 먼저 |

---

## X. 부족한 기능 (레퍼런스 대비)

우선순위: P0 = 다음 작업, P1 = 그다음, P2 = 측정 결과를 보고, P3 = 필요해지면.

| ID | 우선 | 기능 | 레퍼런스 | 지금 | 설계 요지 | 손대는 곳 |
|---|---|---|---|---|---|---|
| X1 | P0 | **결정론 프로브 도구** `probe.inject`·`probe.access`·`probe.session` | CyberStrike `tool/inject-probe/`(15클래스), `access_probe`, `session_probe` | LLM 이 단계마다 페이로드를 하나씩 고르고 `signals.verify_*` 가 사후 판정 | 베이스라인 → 변형 세트 → `signals` 판정 → 증거 묶음을 **도구 호출 1회**로. 송신 하나하나가 `policy.decide`·거버너(X3)를 거쳐 증거로 남음(G5 체인 유지). 클래스별 확정 시 조기 종료. 페이로드 세트는 지금 `signals.py` 가 판정하는 클래스로 한정 | 새 `probes.py`, `tools.py` 등록, `signals.py` 판정 함수 재사용 |
| X2 | P0 | **신호 라우터** (신호 → 프로브 작업 자동 배정, LLM 미호출) | CyberStrike `inspection/web-router.ts`·`dispatcher.ts`(low/info 신호는 모델 호출 없음) | 새 fact 마다 planner LLM 이 처음부터 다음 할 일을 생각 | 새 증거·fact 가 생기면 규칙 표(메서드·경로 패턴·식별자 파라미터·세션 쿠키 유무 등)로 X1 프로브 작업을 바로 백로그에 넣음. `idempotency_key = 프로브:엔드포인트 키`. 정책 판정은 `planner._admit` 그대로. LLM planner 는 라우팅 규칙이 없는 곳과 프로브로 결론이 안 난 곳만 | 새 `routing.py`(기존 `dispatcher.py` 는 가설 재배정이라 이름 분리), `planner.plan` 호출 추가. **Event Router 겸함**: Y5(`LISTEN/NOTIFY`)로 깨우고, 이벤트 종류별로 규칙 처리 → 규칙이 없을 때만 LLM planner. 판정 입력은 X14 의 타입 있는 관찰(X14 선행) |
| X3 | P1 | **worker 병렬화 + 대상 보호 거버너** | artex `engine.go` workerLoop N, CyberStrike `replay/governor.ts`(토큰 버킷·AIMD·서킷 브레이커·실행당 요청 예산) | worker 1개 순차(S0·I4 결정). `backlog.claim` 은 이미 `SKIP LOCKED` | planner 스레드 1 + worker 스레드 N(각자 DB 연결). 깨우기는 `LISTEN/NOTIFY`(Y5). 호스트별 거버너를 `run_tool` 의 정책 ALLOW 직후·송신 직전에. 거버너 오류는 송신 안 함(§8-4). **W9 선행, XD1 결정 필요** | `coordinator.py`, 새 `governor.py`, `worker.run_tool`. **Mac 기준 재설계(2026-12-09)**: 도구 실행 병렬도(worker N)와 LLM 호출 병렬도(X15 슬롯 1~2)를 분리 — worker 가 LLM 을 부를 때는 X15 스케줄러를 거쳐 같은 작업은 같은 슬롯으로(캐시 보존). Y3·Y4·Y8 와 같이 |
| X4 | P1 | **재전송 검증 + 영향 판정기** | CyberStrike `inspection/verification.ts`(재전송 토큰 없이는 전이 거부), `impact-oracle.ts`(proven/downgraded/insufficient) | `RULE_CONFIRMED` 는 응답 1건 패턴. LLM 교차 검증은 **같은 증거를 다른 모델이 다시 읽는 것**이라 재현을 보지 않음 | 확정 전에 원 요청을 재전송해 같은 판정이 재현될 때만 CONFIRMED 후보. 클래스별 영향 조건(외부로 가는 실제 리다이렉트, 실행 증거 없는 반사 XSS 는 강등, 권한 취약점은 다른 신원의 거부 대조 필요)으로 **강등만** 가능. 사람 최종 승인은 그대로. XD2 결정 필요 | 새 `oracle.py`, `worker._create_finding`·`promote_llm_proposed` 경로 |
| X5 | P1 | **다중 계정 권한 테스트** | CyberStrike `access_probe`(교차 신원 BAC/IDOR/BOLA/BFLA), I1 P1 | `auth_sessions.json` 세션은 있으나 신원 간 대조 판정 없음 | X1 `probe.access`: 같은 요청을 세션 A/B/무인증으로 보내 상태·본문 차이로 판정. 세션은 기존 `http_tool.SessionStore` | `probes.py`, `signals.py` 에 권한 분류 추가 |
| X6 | P1 | **PoC 재현 패키지 내보내기** | artex `finding_traffic_export`, I1 P1 | 증거는 있으나 묶음 내보내기 없음 | finding 1건 → 원시 요청·curl·응답 발췌·증거 SHA-256·재현 절차 Markdown/ZIP. G5 출처 체인 API 재사용 | `reporting.py`, `webapi/routers/findings.py` |
| X7 | P2 | **트래픽 코퍼스 + 수동 규칙** | CyberStrike Vortex(코퍼스·DSL·지문) | `proxy.py` 는 기록만. 쌓인 트래픽에 규칙을 일괄 적용하는 층 없음 | `http_exchanges` 테이블(정규화 메서드·경로 템플릿·파라미터·응답 지문). 보안 헤더·쿠키 플래그·오류 노출·기술 지문을 Python 술어로 일괄 적용 → 신호 → X2. Vortex 전체가 아니라 이 패턴만 | 마이그레이션, `proxy.py`, 새 `passive.py` |
| X8 | P2 | **그래프 컨텍스트 압축** | artex `coldgraph.go`·`compaction.go`(N=20 미압축 cold 노드, M=8 digest 병합, 백그라운드) | facts 최근 5개만, 오래된 사실은 사라짐 | `exploration_nodes.last_touched_round`. 일정 라운드 인용·파생 없는 fact 를 대상별로 묶어 `kind='digest'`(payload `inferred=true`)로 요약, 검토 모델로 백그라운드 생성. planner 에는 최근 FACTS + DIGESTS | 마이그레이션(`kind` 에 digest), `explore._context`. X16(컨텍스트 예산)의 실행 단위 부분으로 묶어 진행 |
| X9 | **P1**(2026-12-09 상향) | **라운드 간 공격 체인 목록 / 가설 의존성** | artex planner 공유 todolist(깨어날 때마다 다시 주입, fact 로 단계 완료) | 가설 원장(S2-4)은 있으나 가설 사이 선후 관계 없음. `depends_on` 은 한 응답 안에서만 | 가설 payload 에 `depends_on_hypothesis`·`required_facts`(X14 관찰 타입)·`completion_condition` 추가. 완료는 타입 있는 관찰 존재로 Python 이 판정. 선행이 SUPPORTED 가 아니면 다음 가설의 작업을 백로그에 넣지 않음. Intent 선후(`backlog_deps`)와 가설 논리 의존은 구분. **X14 선행** | `hypotheses.py`, `dispatcher.py` |
| X10 | P2 | **실행 중 작업 감독**(작업 단위 중지·방향 지시) | artex `steer_work`/`kill_work`(planner·사람이 실행 중 worker 에 개입) | 전체 Kill Switch·실행 취소만 | 1단계는 사람만: 웹에서 RUNNING 작업 하나 취소 / 다음 단계 프롬프트에 운영자 메모 주입(`_continue_steps` 루프가 단계마다 확인). LLM 이 하는 개입은 도입하지 않음 | `worker._continue_steps`, `webapi/routers/runs.py` |
| X11 | P2 | **스킬 검색형 로딩** | CyberStrike `skill` 도구 `search/load/unload` + 점수 검색 | `prompts.skills_for` 가 해당 스킬을 매번 전부 붙임(S2-2 로 분류 필터만) | 이름·태그·분류·설명 점수로 상위 2~3개만. **결함 포함**: 지금은 이름 순서로 붙이다 `_SKILLS_MAX_CHARS` 에 닿으면 뒤쪽 스킬이 관련도와 무관하게 빠짐. Mac 기준 이유는 지시 순응이 아니라 prefill 지연. X18 검색 기반이 생기면 그 위로 | `prompts.py` |
| X12 | P2 | **실시간 스트림(SSE) + LLM 호출 진행 신호** | artex activity/log SSE | 웹은 폴링(감사 4초, 자산 20초 등). `model_calls` 는 완료 후 기록이라 "생각 중" 을 모름(V4·V6 미확인) | `structured_chat` 시작 시 `llm_inflight` 기록(또는 메모리 레지스트리) + `/api/runs/{id}/stream` SSE | `local_model.py`, `webapi` |
| X13 | P3 | 커버리지 그래프 화면, 실행 아카이브 패키지(증거 해시 매니페스트), 진단 트래픽 식별 헤더(기본 꺼짐), 범용 자산 가져오기(CSV·nmap XML), 패치 diff 기반 화이트박스 모드 | artex coverage-graph·`task_archive_package`, I1 조사 | 없음 | 필요해질 때 항목별 결정 표 작성 | — |
| X14 | **P0** | **결과 정규화 + 타입 있는 관찰** | CyberStrike `session/web/`(classify·endpoint-template·tech), Vortex 지문 | fact 는 `{tool, success, step, excerpt}` 뿐이라 Python 이 의미를 판정할 수 없음 | 도구별 정규화 함수가 증거에서 관찰을 뽑아 fact payload 에 `observations: [{type, ...}]` 로 추가: `endpoint{method,path,param_names,id_params}`, `auth_scheme`, `set_cookie{name,flags}`, `reflected_param`, `tech{name,version}`, `status_class`, `redirect{location,offsite}`. **발췌 개선(W2)도 여기서**. 관찰은 Python 이 증거 원문에서 뽑은 것만(LLM 값 아님 — §8-5). X2·X9 의 입력 | 새 `normalize.py`, `worker._explore_step`, `audit/signals.py` 재사용. 마이그레이션 없음(payload jsonb) |
| X15 | **P0** | **LLM 런타임 추상화 + 슬롯 스케줄러(Model Router)** | artex `llmpool`(체인 전환은 미채택), CyberStrike `provider/` | `OllamaClient` 하나(Ollama 네이티브 `/api/chat`). 호출 동시성 관리 없음 | ① 클라이언트 인터페이스(`chat(messages, schema 또는 tools, …) -> (응답, model_call_id)`)와 구현 둘: Ollama 네이티브 / OpenAI 호환(llama-server·ds4 등). 프로파일에 `backend` 추가. 루프백 검사·클라우드 태그 차단 공통 ② 모델별 동시 호출 수(슬롯) 세마포어, 작업 id → 슬롯 고정(캐시 보존) ③ `model_call_id` 반환으로 W9 해결 ④ 호출 시작 기록으로 X12 의 "생각 중" 신호. 실패 시 다른 모델로 넘기는 체인은 두지 않음(검증 모델 독립성) | `audit/local_model.py` → `audit/llm/`(클라이언트·스케줄러), `explore.make_llm*` |
| X16 | **P0** | **컨텍스트 예산·압축** (W5·X8·Y1 통합) | norma `compaction`(MicroCompact·AutoCompact·Reactive), artex cold-digest | 개수·글자 수 자르기만. 토큰 예산·요약 없음. 작업 안 STEP_LOG 무한 성장(JD1 상한 없음) | ① 블록별 토큰 예산 조립기(고정 블록은 자르지 않고, 넘치면 실패 — 조용히 자르지 않음) ② 작업 단위: 최근 N단계 원문 + 이전 단계는 `도구·인자 키·상태·증거 sha` 한 줄(원문은 증거 id 로 재조회) ③ 실행 단위: 오래된 fact digest(X8, `inferred`) ④ `context_saturated` 시 예산 축소 재조립 1회 ⑤ **예산은 창 크기가 아니라 역할별 prefill 지연 목표로**(예: Operator 한 단계 prefill 10초 이내 — T4 실측 후 확정) | 새 `contextbudget.py`, `explore._context`, `worker._continue_steps` |
| X17 | P1 | **Operator 실행 루프 하네스** | norma `harness`·`agentcore`(멀티턴 tool-calling, `tool_use`/`tool_result` 짝, 정리 턴, 훅), PydanticAI(Ollama 공급자, Tool/Native/Prompted 출력) | `_continue_steps` = 단계마다 스키마 강제 단발 호출 | 오케스트레이션(coordinator·planner·backlog·policy)은 그대로, **작업 하나 안의 루프만** 교체: 네이티브 tool-calling 멀티턴(파싱 실패 시 스키마 강제로 폴백), 도구 호출은 전부 `run_tool()`, 예산 도달 시 실행 도구를 숨긴 정리 턴 1회, 반복 탐지, 대화 기록은 DB(JSONL 아님)에 저장해 재개. planner 제안·가설 전이·교차 검증 판정은 스키마 강제 유지. **XD5 결정(자체 경량 vs PydanticAI)** | 새 `harness.py`, `worker._continue_steps` |
| X18 | P1 | **지식 계층** | CyberStrike 스킬 7,662개+점수 검색·`TechPlaybook`·cve-mcp, norma `memory` | `agent_skills`(4,000자)·프롬프트만. 지식 베이스·검색 없음 | 층: 방법론(공개 절차 문서) / 기술 스택 플레이북(X14 `tech` 관찰로 바로 선택) / CVE·권고 인텔(오프라인 미러 + 버전 매칭 → **존재 확인 방법**만) / 실행 간 교훈(대상 식별자 제거, **사람 승인한 것만** 승격). 검색: pgvector + 로컬 임베딩 모델(예: `qwen3-embedding:0.6b`) + PostgreSQL 전문 검색 혼합. 프롬프트에는 `KNOWLEDGE(ref)` 로 출처 표시, **증거로 인용 불가**(§9). 가져온 문서는 신뢰 불가 텍스트(§8-5) — 가져올 때 사람 검토. XD6 결정 | 마이그레이션(`vector` 확장, 지식 테이블), 새 `knowledge.py`, `prompts.py` |
| X19 | P2 | **전문 Agent = 프로파일 변형 + Capability 태그** | CyberStrike WSTG 전문가 13개(결정론 라우터가 호출), 아키텍처 제안서(2026-12-09) | 고정 역할 + `agent_profiles`(역할별 변형)·`custom_agents`(허용 도구)·역할별 `hidden_from` | 별도 실행 엔진이 아니라 Operator 가 그 작업에 적용하는 프로파일. 선택은 Python(가설 `vuln_class`·자산 유형). **프롬프트 앞부분은 공통(규칙·도구), 전문가 블록은 끝에** — 슬롯 1~2개 환경에서 캐시를 서로 밀어내지 않게. 도구 노출은 Capability 태그 묶음(메뉴 필터일 뿐, 실행 허가는 `policy.decide`). 초기 2~3개(XD4) | `agent_profiles`(열 추가), `prompts.py` |
| X20 | P2 | **도구 레지스트리 메타데이터 + MCP 변경 감지** | CyberStrike `tool/registry.ts`·`lazy-registry.ts` | `runs.registry()` 가 내장·CLI·MCP 를 같은 `ToolSpec` 으로 통합(이미 있음). 등록은 운영자 선택, 스키마는 서버에서 재수신(이미 있음) | `ToolSpec` 에 선택 항목 `category`·`capabilities`·`timeout_s`·`max_output_bytes`·`health()` 추가(새 추상화 계층 없음). MCP 는 등록 시 스키마 해시를 저장하고, 실행 전(또는 주기적으로) 서버 스키마가 바뀌었으면 그 도구를 **비활성 + 운영자 알림**. 발견된 새 도구는 지금처럼 등록 전까지 비활성 | `audit/models.py`, `admin_mcp.py`, `mcp_client.py` |
| X21 | P1 | **도구 실행 기록 확장** (W9 와 같이) | 아키텍처 제안서(2026-12-09) "Tool Execution Manager" | `tool_invocations` 가 실행·작업·worker·자산·단계·도구·버전·인자·정책·상태·오류·증거·시각·결과 분류를 이미 기록 | 새 테이블·상태 머신 없이 확장: 상태에 `TIMEOUT`·`CANCELLED`, `args_sha256`, `cancel_reason`, `model_call_id`(이 단계를 고른 LLM 호출). 작업 단위 상태·임대는 `backlog_items` 그대로(중복 구현 금지) | 마이그레이션, `worker.run_tool`·`record_invocation` |

---

## Y. 이미 있는 기능의 구조 개선

| ID | 대상 | 지금 | 개선 | 효과 |
|---|---|---|---|---|
| Y1 | LLM 메시지 구조 (`worker._continue_steps`, `explore.propose`) | 단계마다 `TARGET+INTENT+TOOLS+STEP_LOG` 문자열 하나를 새로 만든다. **정정(2026-12-09)**: STEP_LOG 는 끝에 항목이 붙는 형태라 직전 요청과 앞부분이 거의 같고, 같은 모델 연속 호출이면 런타임이 이미 KV 캐시를 재사용한다 — prefill 이 크게 준다는 처음 서술은 과장 | 고정 앞부분 + 단계 결과를 assistant/tool 턴으로 덧붙이는 구조로. 실제 이득은 ① 모델이 자기 이전 결정을 이력으로 봐서 흐름이 일관 ② 병렬화(X3)·다른 호출 끼어들기 이후에도 슬롯 고정(X15)과 함께 캐시 단위 유지. **X17 에 흡수** | 일관성·캐시 유지 |
| Y2 | `worker._worker_decide` | 탐색 작업마다 1단계 전에 "제안을 그대로 쓸지" LLM 호출 1회. read 전용 제안일 때만 동작 | 1단계부터 `_continue_steps` 루프가 SUGGESTED 를 보고 고르게 통합 | 작업당 LLM 호출 1회 절감, 코드 경로 하나 제거 |
| Y3 | `planner.py:91` 탐색 제안 조건 | READY/RUNNING 이 하나라도 있으면 탐색 제안을 안 한다. 직렬 구조에선 맞지만 병렬화하면 **큐가 빌 때까지 계획이 멈춤** | "열린 탐색 작업 수 < 목표치(worker 수 × 2)" 로. X3 와 같이 | 파이프라인 정지 방지 |
| Y4 | 큐 우선순위 (`backlog.claim ORDER BY priority`) | 탐색 80, 재배정 70 고정 | 신호 강도(규칙 확정 > 의심 > 없음)·가설 상태·자산 미접촉 여부로 점수. X2 라우터 작업이 LLM 제안보다 먼저 | 같은 시간에 커버리지 증가 |
| Y5 | 깨우기 (`coordinator._wait_for_wake`, `db.notify_change`) — **X2 Event Router 와 같이 진행** | 0.5초마다 `change_events` 와 `runs.status` 를 조회 | `notify_change` 에 `pg_notify('run_<id>', kind)` 추가, 대기는 `LISTEN` + 타임아웃(하트비트). `change_events` 는 감사·복구용으로 유지 | DB 폴링 제거, 반응 지연 감소 |
| Y6 | `worker.py`(1,255줄)와 순환 import | 단계 루프·신호 승격·finding CRUD·재검증·자산 관찰이 한 파일. `runs↔explore↔worker` 순환으로 지연 import 7곳(`worker.py:95,1000,1104,1122`, `explore.py:349`, `prompts.py:156` 등). `explore.llm_for` 와 `worker._llm_for` 중복 | `steps.py`(단계 루프), `promotion.py`(신호→발견), `findings.py`(finding 생성·이력·재검증)로 분리. LLM 팩토리·도구 메뉴(`visible_tools`, `tool_overrides`)는 새 `agentctx.py` 로 모아 순환 제거 | 수정 범위 축소, 테스트 격리 |
| Y7 | `dispatcher.redispatch` | 가설마다 쿼리 1회(N+1). 재배정 작업의 1단계가 원 작업과 **같은 요청을 다시 보낸다**(같은 tool+args) | 조인 1회로. 재배정 1단계는 기존 증거를 STEP_LOG 1단계로 재사용하고 송신 생략 | 대상 요청 절약, 의미 동일 |
| Y8 | `planner._admit` | 계획 주기마다 PENDING·승인 대기 항목 전부를 `policy.decide` 로 다시 판정. 제외 목록이 있으면 매번 DNS 조회 | 승인 대기 항목은 `approval` 이벤트가 있을 때만 재판정. DNS 는 한 주기 안에서만 메모(주기 넘어 캐시하지 않음 — W8 취지) | 계획 주기 시간 감소 |
| Y9 | 시간 예산 (`coordinator.py:116`) | `run start` 할 때마다 `timeout_s` 를 새로 잰다 — 재개하면 총 실행 시간이 예산을 넘을 수 있다 | 실행 누적 시간 기준으로 바꿀지 YD1 로 결정 | §5 "최대 실행 시간" 과 일치 |

---

## Z. 제거 대상과 코드 최적화

### Z-제거

| ID | 대상 | 근거 | 처리 |
|---|---|---|---|
| Z1 | `autonomy`(approval/full) | `policy.decide` 등 판정 경로 어디에서도 읽지 않는다(grep). CLI·API·UI 입력과 표시(`cli.py:312` 안내문), `runs.AUTONOMY_LEVELS`, `test_autonomy_binary.py` 만 남음. 운영자에게 효과 있는 설정처럼 보이는 것 자체가 문제 | 입력·표시 제거. 컬럼 유지/삭제는 ZD1 |
| Z2 | 폐기 설정 호환 코드 | `max_calls_per_run`(`audit/schemas.py:107,121,316`, S2-0 폐기), 알림 `min_severity`(`cli.py:75-80` doctor 검사 등 6곳, D7 폐기), `RISK_LEVELS`(W7) | 폐지 표시 기간 끝 — 스키마에서 키 삭제(남아 있으면 doctor 가 경고하고 무시) |
| Z3 | `tests/fixtures/legacy_run/`(구 SQLite 오케스트레이터 약 460줄) | `tests/helpers.py` 의 보고서 서식 테스트만 쓴다. 실제 보고서는 PostgreSQL 경로(`reporting.py`) | 보고서 테스트를 `reporting.py` 경로로 옮긴 뒤 삭제 |
| Z4 | `agent_layout` classic/operator 이중 경로 | S4 측정용 스위치. 두 경로가 계속 남으면 모든 변경을 두 번 검증해야 함 | 측정 2차 후 진 쪽 제거(나머지 스위치 `worker_findings`·`hypotheses`·`coverage_reviews_max` 도 같은 기준) |
| Z5 | `claude_cli` 공급자 | 스스로 "임시 테스트 전용" 으로 표시(`audit/claude_cli_model.py`). 프롬프트가 외부로 나가는 경로 | ZD2 결정(측정 비교용으로 남길지) |
| Z6 | `prompts.set` | 내장 `set` 을 가린다(같은 파일 `scope_kinds_fit` 주석이 이 문제를 우회) | `set_prompt` 로 이름 변경 |

### Z-최적화

| ID | 대상 | 지금 | 개선 |
|---|---|---|---|
| O1 | prefill | Y1·X15·X16 참고 | 슬롯 고정 + 앞부분 고정 + 컨텍스트 예산 |
| O2 | `explore._tools_text` | 도구를 하나 넣을 때마다 누적 dict 전체를 다시 `json.dumps`(도구 수 제곱) | 도구별 직렬화 길이를 한 번만 계산해 누적 |
| O3 | Ollama 모델 상주 | `keep_alive` 미지정 → 서버 기본값으로 내려갔다 다시 로드될 수 있음 | **완료**(W1, 2026-12-09) |
| O4 | `traces._where` | `ILIKE '%q%'` 4컬럼 전체 스캔 | 데이터가 커지면 `pg_trgm` GIN 인덱스(파일 주석의 계획대로) |
| O5 | 에이전트 스프라이트(`web/public/agents/boo/sprites`, 약 42MB) | 원본 512px 16프레임을 그대로 받음 | 화면 표시 크기 축소본·WebP(디자인은 그대로, 크기만) |
| O6 | `http.request` 연속 송신 | 요청마다 opener 생성, 연결 재사용 없음 | X1 프로브가 한 번에 여러 요청을 보낼 때만 의미 — 업스트림 프록시가 없을 때 호스트별 연결 재사용 |

---

## 5. 결정 필요 (착수 전 사용자 확인)

| ID | 질문 | 제안 기본값 |
|---|---|---|
| XD1 | worker 병렬화(X3)를 지금 착수할지 — S0·I4 에서 "순차 유지"로 정했던 것을 바꾸는 결정 | 착수. 기본 worker 1, 거버너·W9 적용 후 측정에서 나을 때 3 으로 |
| XD2 | 재전송 검증(X4)을 통과한 규칙 신호를 자동 확정(`RULE_CONFIRMED`)으로 둘지 | 재전송 재현 + 영향 조건 충족 = 자동 확정, 하나라도 빠지면 `RULE_SUSPECTED/NEEDS_REVIEW` |
| XD3 | PAST_FAILURES(W4)에 다른 실행 기록을 쓸지 | 같은 실행만. 다른 실행은 같은 회사·같은 자산일 때만, 설정으로 켬 |
| YD1 | 시간 예산(Y9) 기준 | 실행 누적 시간(재개해도 합산) |
| ZD1 | `autonomy` 컬럼 | 입력·표시만 제거, 컬럼은 과거 기록 보존용으로 유지(마이그레이션 없음) |
| ZD2 | `claude_cli` 공급자 | bench 비교용으로 유지하되 README 에서 "테스트 전용" 명시 유지 |
| XD4 | 전문 Agent(X19) 초기 개수 | 2~3개(Web/API, Validation, Recon). 늘리는 것은 bench 결과로 |
| XD5 | Operator 하네스(X17) | 자체 경량 하네스(norma 설계 참고, Apache-2.0 — 참고 시 출처 표기)를 1순위로 하고, PydanticAI 를 1주 시범 구현해 bench 비교. PydanticAI 채택 조건: 도구 실행 가로채기·메시지 이력 가공·호출별 사용량 기록을 몽키패치 없이 할 수 있을 것 |
| XD6 | 지식 계층(X18) 1단계 범위 | 방법론 + 기술 스택 플레이북 + 스킬 관련도 검색까지. CVE 인텔 미러와 실행 간 교훈은 2단계 |
| XD7 | 기본 LLM 런타임(X15) | T4 실측으로 결정(Ollama / llama-server / ds4). 결정 전까지 Ollama 기본, 나머지는 프로파일 `backend` 로 선택 |

## 6. 측정 (`scripts/bench.py`)

- 구성(arm) 추가: `ctxfix`(W1~W5·X16) / `+probe`(X1·X2·X14) / `+chain`(X9) / `+oracle`(X4) / `+parallel`(X3·X15) / `+harness`(X17, 자체·PydanticAI 각각) / `+knowledge`(X18) / `+specialists`(X19).
- 지표 추가: 확정 발견당 LLM 호출 수, `prompt_tokens` 합계, `context_saturated` 횟수, 시간당 접촉 자산 수, 대상 요청 수, 호출당 prefill·decode 시간(캐시 적중 추정), 중복 작업·중복 도구 호출 비율, 재현 성공률, 호스트별 요청량, 병렬 실행 정합성 오류.
- 대상: 로컬 취약 앱 + 알려진 취약점 목록(`--truth`). 같은 구성을 여러 번 돌려 분산 확인. **나빠지는 구성은 채택하지 않는다**.
- 측정 기준 장비는 Mac Studio. 7B 로는 구성 차이보다 모델 한계가 지표를 지배할 수 있다(S7 기록). W·X14·X1·X2·X15·X16 은 모델과 무관하게 이득이 예상되므로 장비 도착 전에 진행 가능.

## 7. 작업 순서

원칙: **타입 있는 관찰(X14) → 결정론 라우팅(X2)·가설 의존(X9)** 순서, **W9 → 병렬화(X3)** 순서, 런타임·컨텍스트(X15·X16)는 장비 도착 전에.

| 순서 | 작업 | 마이그레이션 | 비고 |
|---|---|---|---|
| 1 | ~~W1·W3·W6·W7·W10~~ | 0036 | **완료 2026-12-09**(부록 A 의 W) |
| 2 | W4·W5 + X16(작업 단위 압축·예산 조립기) | — | 컨텍스트 품질·데이터 격리. 측정 `ctxfix` |
| 3 | X14(W2 포함) | — | 이후 단계의 입력 |
| 4 | X15(런타임 추상화·슬롯·`model_call_id`) → W9·X21 | `tool_invocations` 열 | 장비 도착 전 가능(Ollama 로 검증) |
| 5 | W8 | — | 정책 경로 보강 |
| 6 | Y2·Y6(분리만, 동작 불변)·Z1·Z2·Z6 | — | 정리. 다음 단계 수정 범위를 줄임 |
| 7 | X1·X2(+Y5 Event Router) | — | 측정 `+probe` |
| 8 | X9 | — | 측정 `+chain` |
| 9 | X3·Y3·Y4·Y8 | — | XD1 결정 후. 측정 `+parallel` |
| 10 | X17 | 대화 기록 테이블 | XD5 결정 후. 측정 `+harness` |
| 11 | X4·X6·X5 | 필요 시 findings 열 | 측정 `+oracle` |
| 12 | X18 1단계 | `vector` 확장, 지식 테이블 | XD6. 측정 `+knowledge` |
| 13 | X8(실행 단위 digest)·X19·X20·X7 | `kind` 확장, `http_exchanges` | 측정 결과 보고 |
| 14 | X10~X13, Z3·Z4·Z5, O 항목 | — | 수시 |

## 8. 도입하지 않는 것

| 대상 | 사유 |
|---|---|
| artex LLM 대체 승인(intercept judge, 심사 실패 시 기본 허용) | §8-4(불명확 시 거부)·§10(최종 승인은 사람)과 충돌 |
| artex Bash `ModeBypass`(임의 셸) | §8-2·§8-7. 셸은 `shell.*` + 인터셉트 규칙 승인으로만 |
| CyberStrike 권한 기본 허용(`"*": "allow"`), 모델이 범위 목록을 넘기는 `scope_check` | 범위는 Python 정책이 강제(§8-1·§8-3) |
| artex·CyberStrike 의 LLM 이 실행 중 worker 를 중지·조종하는 기능 | X10 은 사람만 |
| artex `llmpool`(클라우드 페일오버), `selfupdate`, ScopeSentry 동기화 | 로컬 우선·소스 배포·특정 제품 전용 |
| 아키텍처 제안서의 별도 Agent Orchestrator 계층(Goals Agent / Agent Router) | 목표 분해는 이미 있고(`decompose_goal`), 라우팅은 Python(X2)이 맡음. 계층을 더하면 LLM 호출만 늘어남 |
| 전문 Agent 를 독립 실행 엔진·독립 큐로 | Worker 가 프로파일을 적용하는 방식(X19). 큐는 중앙 backlog 하나 |
| Tool Execution 상태 `CREATED`/`QUEUED` 와 별도 실행 테이블 | `backlog_items` 임대와 중복. `tool_invocations` 확장(X21)으로 충분 |
| 모델 실패 시 다른 모델로 자동 전환하는 체인 | 생성 모델과 검증 모델의 독립성이 깨짐. 실패는 기록하고 그 단계를 건너뜀(§7) |
| finding 위험도(MD1), 저장 암호화·파기(P), 다중 사용자(Q) | 2026-12-01 결정 유지. 다시 꺼낼 때 `git show fa44b33:docs/UPGRADE_PLAN.md` 의 M·P·Q 결정 표부터 |

---

## AR. 목표 아키텍처와 계층 책임 (2026-12-09, 아키텍처 제안서 검토 반영)

사용자가 제출한 "ARTEX 자율 탐색 엔진 + CyberStrike 도구 플랫폼" 제안서를 코드와 대조해 반영한 결과. **목표 구조이지 모듈을 새로 만들라는
뜻이 아니다** — 이미 있는 것은 확장하고, 새 계층은 책임이 실제로 빈 곳에만 둔다. 이 섹션은 설계만이고 코드·마이그레이션은 §7 순서대로.

### AR1. 계층 ↔ 현재 모듈

| 목표 계층 | 현재 모듈 | 상태 | 할 일 |
|---|---|---|---|
| Engagement / Scope | `config/scope.json`, `runs.create_run`, `audit.policy` | 있음 | — |
| 목표 분해 | `explore`(`decompose_goal`) | 있음 | 별도 Orchestrator 계층 없음(§8) |
| 중앙 Planner (Intent·의존·우선순위·가설) | `planner.plan`, `explore.propose`, `hypotheses`, `dispatcher` | 있음 | X9(가설 의존), Y4(우선순위) |
| Event Router / 결정론 라우팅 | `change_events` 폴링, `triggers`, `enrich` | 부분 | X2 + Y5 |
| Frontier / Backlog | `backlog`(`SKIP LOCKED`, 임대, `backlog_deps`) | 있음 | 유지 |
| Worker Pool / 전문 Agent | `coordinator`(worker 1), `worker`, `agent_profiles`·`custom_agents` | 부분 | X3, X17, X19 |
| LLM 런타임 / Model Router | `audit/local_model.OllamaClient`, `llm_profiles`, 역할별 모델 | 부분 | X15 |
| 컨텍스트 조립 | `explore._context`, `worker._continue_steps` | 부분 | X16 |
| Policy Engine | `policy.decide`, `audit.policy`, 인터셉트 규칙, 승인 | 있음 | W8 |
| 대상 보호(Host Governor) | 없음(지연 15초 상한·반복 차단만) | 없음 | X3 |
| Tool Execution 기록 | `worker.run_tool`, `tool_invocations` | 있음 | X21 |
| Tool Platform (Registry·Adapter·MCP) | `runs.registry`·`ToolSpec`, `tools`·`ext_tools`·`http_tool`, `audit/mcp_client`, `admin_mcp`(조회·운영자 등록) | 있음 | X20 |
| Result Normalizer | `evidence`, `worker._observe_assets`, `signals` | 부분 | **X14** |
| Evidence & Finding | `evidence`, `signals`, `fingerprint`, 교차 검증, 사람 검토 | 있음 | X4·X5·X6 |
| Graph / Coverage / Knowledge | 이중 그래프(`exploration_*`, `assets`), `reporting.coverage` | 부분 | X8·X13·X18 |

### AR2. 책임 경계 (제안서 §14 질문에 대한 답)

1. **Planner 와 전문 Agent**: 전문 Agent 는 Intent 를 **제안만** 한다. 백로그 등록은 planner 의 `_admit`(정책 사전판정)만 한다.
2. **Intent 의존과 가설 의존**: Intent 선후는 `backlog_deps`(작업 단위). 가설 의존은 가설 노드의 `depends_on_hypothesis` + 타입 있는 관찰로 Python 이 완료 판정(X9·X14).
3. **Worker 와 Agent**: Worker = 실행 슬롯(DB 연결·임대 보유). Agent = Worker 가 그 작업에 적용하는 프로파일(프롬프트·스킬·Capability·모델).
4. **도구 통합**: 이미 `ToolSpec` 하나로 내장·CLI·MCP 를 통합. 새 추상화 계층 없이 메타데이터만 더함(X20).
5. **Registry 와 MCP Discovery**: Discovery 는 조회만. 실행 가능 등록은 운영자 선택(현행). 등록 후 서버 스키마 변경은 감지해 비활성(X20).
6. **Capability 와 정책**: Capability 는 도구 메뉴 필터. 실행 허가는 `policy.decide()` 만. Capability 판정 실패도 거부로 처리하되 정책 판정을 대신하지 않음.
7. **실행 상태와 Backlog**: `backlog_items` = 작업 단위 상태·임대. `tool_invocations` = 도구 호출 단위 기록(X21). 상태 머신을 하나 더 만들지 않음.
8. **동시성·예산**: 대상 쪽은 호스트 거버너(송신 직전), 모델 쪽은 슬롯 스케줄러(X15). 둘은 분리. 거버너·스케줄러 상태가 불명확하면 보내지 않음.
9. **Trace·Fact 공유 범위**: 같은 실행이 기본. 다른 실행은 같은 회사·같은 자산 + 설정으로 켤 때만(W4·XD3). Raw trace 와 검증된 fact 는 구분해 표시.
10. **Evidence·그래프 확장**: 증거 구조는 그대로. fact payload 에 타입 있는 관찰 추가(X14), 오래된 fact 는 digest(X8, 원본 참조 보존).
11. **먼저 할 것**: X14 → X2 → X15·X16 → W9 → X3. 관찰이 타입 없이 쌓이면 라우터·가설 의존·커버리지가 모두 LLM 해석에 기대게 된다.

### AR3. 보안 불변식 (제안서 §10 을 기존 §8 과 합친 판)

1. 모든 도구 호출은 `worker.run_tool()` → `policy.decide()` 한 경로. 새 Adapter·MCP·프로브·라우터·병렬 Worker·하네스도 예외 없음.
2. Agent 는 Tool Registry·권한·정책·범위·인터셉트 규칙을 바꿀 수 없다.
3. Capability 는 실행 허가를 대신하지 않는다.
4. **승인 경로에 LLM 판정을 두지 않는다.** (제안서의 "LLM Judge 는 DENY 를 ALLOW 로 바꿀 수 없다" 를 이렇게 바꿈 — 이 저장소에는 LLM Judge 가 없고 도입하지 않기로 했다. 원래 문구는 Judge 가 있는 것을 전제로 읽혀 도입 근거로 쓰일 수 있다.)
5. 정책·거버너·스케줄러 오류나 승인 불명확 시 보내지 않는다.
6. Scope 와 최종 목적지는 실행 직전에 확인(W8 포함).
7. 외부 콘텐츠·도구 출력·가져온 지식 문서는 신뢰 불가 입력.
8. 증거·감사·판정 이력은 추가 전용.
9. LLM 주장만으로 확정하지 않고, 지식(X18)은 증거로 인용할 수 없다.
10. 사람의 최종 검토·승인 유지.
11. Kill Switch 는 LLM·Agent·하네스와 독립.
12. 병렬 실행에서도 회사·실행·자산 데이터 격리.
13. 실행 취소는 이미 보낸 요청·부작용이 사라졌다는 뜻이 아니다.
14. 기존 DB 데이터·증거·외래키·체크리스트 이력 보존.

### AR4. 레퍼런스에서 가져올 것 / 뺄 것 (요약)

| 출처 | 가져올 것 | 뺄 것 |
|---|---|---|
| artex | 공유 todolist·가설 의존(X9), 이벤트 구동 planner(X2·Y5), planner/worker 분리 병렬(X3), 실행 단위 digest(X8), 정리 턴(X17) | LLM 대체 승인, Bash `ModeBypass`, LLM 이 worker 를 조종 |
| CyberStrike | 결정론 라우터(X2)·프로브(X1), 재전송 검증·영향 판정(X4), 전문가 프로파일(X19), lazy 스킬·지식(X11·X18), 거버너(X3), 반복 탐지(X17) | 권한 기본 허용, 모델이 넘기는 범위 목록 |
| norma | 압축 3단계·하네스 루프 설계(X16·X17, Apache-2.0) | 자체 권한 체계(정책 경로가 둘이 됨), JSONL 기록(DB 로 대체) |

---

## T. Mac Studio 로컬 LLM 구성 (장비 도착 후 착수)

대상: Mac Studio M5 Ultra(36코어 CPU·80코어 GPU, 256GB, 2TB).

**T1. 모델 배정(구성 A)**

| 역할 | 모델 | 메모리(대략) |
|---|---|---|
| planner·goals·worker | DeepSeek-V4-Flash-0731 4비트 GGUF(`hf.co/unsloth/DeepSeek-V4-Flash-0731-GGUF:UD-Q4_K_XL`) | 약 165GB |
| verifier·analyst·reporter·Coverage critic | Qwen3.6-27B Q8(`qwen3.6:27b-q8_0`) — 다른 계열(SD8) | 약 30GB |
| (후보) 빠른 보조 역할(발췌 요약·digest·분류) | 소형 MoE(예: Qwen3.6-35B-A3B 4비트) 또는 27B 를 Q6 으로 낮춰 여유 확보 — T4 에서 비교 | 약 20GB |
| (X18) 임베딩 | 소형 임베딩 모델(예: `qwen3-embedding:0.6b`) | 1GB 안팎 |

- 두 모델 동시 상주(약 195GB). 구성 B(A 가 느리거나 구조화 출력이 불안정할 때): 역할을 뒤집는다.
- Ollama 공식 `deepseek-v4-flash` 는 클라우드 태그뿐 — 로컬은 HF GGUF(Ollama 0.31.1 이상). 환각률이 높다는 공개 평가가 있어 Reviewer 를 같은 모델로 두지 않는다.

**T2. 코드 변경** — 구현됨(2026-12-09, 부록 A 의 W): 프로파일 `num_ctx`·`temperature`·`keep_alive`, 클라우드 태그 거부, `context_saturated`.

**T3. 설정**: 프로파일 4개(`ms-dsv4-agent` num_ctx 65536 temp 0.2, `ms-dsv4-worker` temp 0, `ms-qwen27-verify`, `ms-qwen27-fast`), `max_response_bytes` 1MB. **수정(2026-12-09)**: Qwen3.6 프로파일은 사고 모드 품질을 위해 num_ctx 131072 이상(모델 카드 권장 128K). num_ctx 는 모델 한도가 아니라 X16 의 지연 예산으로 정하되 이 하한은 지킨다. 런타임은 X15 `backend` 로 선택(XD7).
macOS: `sudo sysctl iogpu.wired_limit_mb=237568`(재부팅 시 초기화), `OLLAMA_HOST=127.0.0.1:11434`, `OLLAMA_MAX_LOADED_MODELS=2`,
`OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_NUM_PARALLEL=1`(X3·X15 착수 시 2 시험 — 슬롯마다 KV 메모리 필요, §0-2 여유 약 35GB 안에서), `OLLAMA_CONTEXT_LENGTH=32768`(프로파일 `num_ctx` 가 우선), `OLLAMA_FLASH_ATTENTION=1`.

**T4. 검증**: ① `ollama ps` 에서 두 모델 `100% GPU` 상주 ② 프로파일별 구조화 출력 20회 → 스키마 실패율 10% 초과면 구성 B
③ 로컬 취약 앱 1회 진단 → `model_calls.duration_ms`·토큰·종료 사유 ④ 구성 A·B·기존 7B 를 bench 로 비교
⑤ **멀티턴 회귀**: 같은 대화를 5턴 이상 이어 출력이 깨지지 않는지(V4 런타임의 프롬프트 캐싱 오류 이력) ⑥ 사고 모드 + 구조화 출력 동시 사용 20회 ⑦ 런타임별(Ollama·llama-server·ds4) prefill·decode 실측과 슬롯 1·2 비교 → X16 지연 예산·XD7 확정.

---

## 부록 A. 완료 섹션 색인

코드 주석이 참조하는 섹션 문자. 상세 설계·결정 기록은 해당 날짜의 커밋과 `git show <커밋>:docs/UPGRADE_PLAN.md` 로 본다.

| 섹션 | 날짜 | 내용 | 상태 |
|---|---|---|---|
| A | 2026-11-02 | 정책 엔진: 도구 위험도 체계 삭제(A1, `ToolSpec.read_only` 만 남김), 실패 귀속 `outcome_class`(A2), 차단 프레이밍 `policy.frame_block_message`(A3). `autonomy` 는 판정에 영향 없음으로 확정 | 완료 (잔재는 W7·Z1) |
| B | 2026-11-02 | 웹 IA: 사이드바(B1), 전역 findings/traffic 화면(B2), 대시보드, 라우터 분리(`admin_*.py`), 표 밀도 | 완료 |
| C·D | 2026-11-02 | A·B 작업 순서와 리스크 | 해소 |
| E | 2026-11-02 | MCP stdio, 스킬 ZIP 업로드(SKILL.md 만 읽음), LLM 원문 기록 `model_calls.request_text/response_text`(0020). llmpool·selfupdate·mcphttp 미채택 | 완료 |
| F | 2026-11-13 | 에이전트·MCP·스킬 관리 화면(F1~F3, F3a 도구 가시성·F3b 트리거 `triggers.py`), 에이전트 프롬프트 버전, 커스텀 에이전트(F5) | 완료 |
| G | 2026-11-14 | finding 품질: 위험도 제거(G-S, D7), fingerprint·중복 제거(G1), LLM 교차 검증(G2), 검토자 편집·이력(G3), 상세 화면 분리(G4), 증거 출처 체인·전역 자산(G5-a/b), 실행 비교(G6) | 완료 |
| H | 2026-11-17 | G 점검 결함 수정: fingerprint 매개변수(H1), 실행 비교 분류(H2), 교차 검증 구멍(H3), 승인 후 변경 경고(H4), 리다이렉트 범위 재검사(H5), 환경 프록시 미사용(H6), 정리(H7) | 완료 |
| I | 2026-11-17 | 레퍼런스·상용 도구 조사 후보 | 남은 후보는 X 로 흡수 |
| J | 2026-11-21 | 작업 단위 다단계 루프 `worker._continue_steps`(단계 상한 없음 JD1, 반복·실패·정책·마감으로 종료) | 완료 |
| K | 2026-11-24 | 자체 `http.request` 도구와 인증 세션(`auth_sessions.json`, 비밀값은 환경 변수 이름만), 도구 메뉴 축소 | 완료 |
| L | 2026-12-01 | 결정론 신호 오탐 수정, LLM 단독 확정 차단(LD1: provisional 기본) | 완료 (CLI 문구 잔재는 W6) |
| M | 2026-12-01 | 위험도·공식 체크리스트·보고서 템플릿 | 전부 보류 |
| N | 2026-12-01 | 범위 모델 확장: `cidr`(IP 리터럴만), `*.도메인`(서브도메인만) — `audit.policy.host_matches` | 완료 |
| O | 2026-12-01 | sqlmap·nuclei·ffuf·interactsh 래퍼(`ext_tools.py`, 고정 플래그) | 래퍼 완료, 실제 도구 미검증 |
| P | 2026-12-01 | 고객 데이터 수명주기: 암호화·파기·보관기한 안 함, 디스크 암호화 권고 | 하지 않음 |
| Q | 2026-12-01 | 다중 사용자·역할 | 하지 않음 |
| R | 2026-12-06 | 현업 평가 후속 요약, 헤더만 다른 같은 요청 반복 차단(`NEAR_REPEAT_MAX=3`), 부트스트랩 `http.request` GET/HEAD/OPTIONS 허용 | 완료 |
| S | 2026-12-09 | 에이전트 구조 재편: LLM 호출 상한 삭제(S2-0), worker 발견 제안(S2-1), 스킬 분류 태그(S2-2), Coverage critic(S2-3), 가설 원장(S2-4), operator 레이아웃·정체 종료·`think`·Dispatcher 재배정(S2-5), 검증 계획·측정 비교(S4), bench 하네스(S7). 목표 역할 구조(S1)는 `/agents` 화면 기준 | 구현 완료, **측정 미수행**(§6) |
| U | 2026-12-06 | 시간 기반 신호(대조 있으면 확정·없으면 `RULE_SUSPECTED`), 지연 15초 초과 거부, OOB 토큰 상관 | 완료, 실제 interactsh 미검증 |
| V | 2026-12-08 | 에이전트 상태 캐릭터 에셋(`web/public/agents/boo`, 생성 스크립트 `tools/boo`) + `/agents` 화면·`agent-status` API. 캐릭터 외형은 고정, 색·소품만 에이전트별 | 완료, 렌더링·진행 중 신호 미확인(X12·O5) |
| W(1·3·6·7·10) | 2026-12-09 | 프로파일 `num_ctx`·`temperature`·`keep_alive`(설정·프로파일 모두), 입력 토큰이 `num_ctx-256` 이상이면 `model_calls.context_saturated`(0036, num_ctx 설정 시에만 판단), 클라우드 태그(`:cloud`·`-cloud`) 거부(W1/T2); worker 의 TOOLS 블록을 도구 단위로 절단(W3); CLI 교차 검증 문구(W6); 탐색 프롬프트·docstring·`RISK_LEVELS`·MCP 도구 설명의 폐기된 위험도 표현 정리, 부트스트랩 프롬프트를 실제 규칙(`is_read_call`)으로(W7); `fastapi` 없으면 테스트 건너뜀, 외부 도구 환경에서 `*proxy*` 변수 전부 제거(W10). 신규 `test_context_options.py` | 완료(전체 505 테스트 통과, 실제 Ollama 로 `num_ctx` 효과는 미확인) |
