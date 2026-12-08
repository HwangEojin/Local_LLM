"use client";

// 에이전트 상태 화면. 역할 구성은 UPGRADE_PLAN.md 섹션 S1(목표 구조)을 따르고, 상태는 진단 하나의 DB 기록
// (/api/runs/{id}/agent-status)에서 읽는다. 새 진단 로직 없음. 캐릭터(boo) 애니메이션은 서버가 읽은 상태가 바뀔 때만 바뀐다
// (추측·LLM 출력으로 전환하지 않음). 후보 발견은 확정 취약점이 아니고, 완료는 모든 영역 검증 완료가 아니다.
// 캐릭터는 LLM 역할만 둔다. LLM 이 아닌 Python 코드·함수(Coordinator·Policy·Evidence·Dispatcher·결정론적 검증기)는 이름만 적은 상자로 표시한다.
import { useCallback, useEffect, useRef, useState } from "react";

import { Banner, Empty, inputCls } from "@/components/ui";
import { api } from "@/lib/api";
import { usePolling } from "@/lib/usePolling";

type StateInfo = { sprite: string; label: string; source: string };
type Manifest = { agents: Record<string, { avatar: string; states: Record<string, StateInfo> }> };
type RunRow = { id: string; run_code?: string; status: string };
type AgentStatus = {
  run: { id: string; run_code?: string; status: string };
  loop_running: boolean;
  killed: boolean;
  layout?: string;
  agents: Record<string, { state: string | null; basis: string }>;
};

// LLM 역할 = 캐릭터 카드(sprite=boo 캐릭터 키). Coverage critic 은 전용 그림이 없어 policy 그림을 재사용(사용자 결정 2026-12-08).
const NODES: { key: string; name: string; sprite: string; note: string; pos: [number, number] }[] = [
  { key: "strategist", name: "Strategist", sprite: "planner", note: "현재 planner 가 겸함", pos: [100, 235] },
  { key: "operator", name: "Operator", sprite: "worker", note: "현재 worker 확장", pos: [560, 235] },
  { key: "critic", name: "Coverage critic", sprite: "policy", note: "종료 직전 Coordinator 가 호출", pos: [330, 535] },
  { key: "reviewer", name: "Reviewer", sprite: "verifier", note: "다른 계열 검토 모델", pos: [560, 535] },
  { key: "reporter", name: "Reporter / analyst", sprite: "reporter", note: "문구·체크리스트 분석", pos: [810, 535] },
];
// LLM 이 아닌 구성요소 = 이름만 적은 상자(sub=코드 위치/상태 설명)
const BOXES: { key: string; name: string; sub: string; pos: [number, number]; w: number; dashed?: boolean }[] = [
  { key: "coordinator", name: "Coordinator", sub: "coordinator.run_loop", pos: [560, 45], w: 150 },
  { key: "dispatcher", name: "Dispatcher", sub: "미구현", pos: [330, 235], w: 130, dashed: true },
  { key: "evidence", name: "Evidence", sub: "evidence.store", pos: [810, 235], w: 140 },
  { key: "policy", name: "Policy", sub: "policy.decide", pos: [330, 380], w: 130 },
  { key: "rules", name: "결정론적 검증기", sub: "규칙 신호(RULE_*)", pos: [810, 360], w: 150 },
];
const BOX_H = 56;
const STATE_KO: Record<string, string> = {
  IDLE: "대기", PLANNING: "실행 중", TOOL_CALL: "실행 중", DONE: "완료", FAILED: "실패", KILLED: "중지됨",
  POLICY_BLOCKED: "차단 있음", AWAITING_APPROVAL: "승인 대기",
};
const BOX_STATES = ["IDLE", "PLANNING", "DONE", "FAILED"];
const BASE = "/agents/boo/";

// 화살표 = 소스에서 확인한 호출·데이터 흐름. 점선 = 이벤트·제안·미구현 역할이 낀 간접 경로. 직각으로 꺾는다.
const W = 1000, H = 670, NW = 160, NH = 190;
type Pt = [number, number];
const EDGES: { from: string; to: string; label: string; pts: Pt[]; lx: number; ly: number; anchor?: "start" | "end"; dashed?: boolean; both?: boolean }[] = [
  { from: "coordinator", to: "strategist", label: "계획 호출", pts: [[485, 45], [100, 45], [100, 140]], lx: 290, ly: 37 },
  { from: "coordinator", to: "operator", label: "작업 배정", pts: [[560, 73], [560, 140]], lx: 568, ly: 112, anchor: "start" },
  { from: "evidence", to: "coordinator", label: "변경 이벤트(재계획 신호)", pts: [[810, 207], [810, 45], [635, 45]], lx: 722, ly: 37, dashed: true },
  { from: "strategist", to: "dispatcher", label: "가설", pts: [[180, 235], [265, 235]], lx: 222, ly: 227, dashed: true },
  { from: "dispatcher", to: "operator", label: "배정", pts: [[395, 235], [480, 235]], lx: 437, ly: 227, dashed: true },
  { from: "operator", to: "evidence", label: "도구 결과", pts: [[640, 235], [740, 235]], lx: 690, ly: 227 },
  { from: "strategist", to: "policy", label: "제안 사전 판정", pts: [[100, 330], [100, 380], [265, 380]], lx: 182, ly: 372 },
  { from: "operator", to: "policy", label: "실행 전 판정", pts: [[520, 330], [520, 380], [395, 380]], lx: 457, ly: 372, both: true },
  { from: "critic", to: "policy", label: "빠진 가설 제안", pts: [[330, 440], [330, 408]], lx: 338, ly: 430, anchor: "start", dashed: true },
  { from: "evidence", to: "rules", label: "규칙 판정", pts: [[810, 263], [810, 332]], lx: 818, ly: 303, anchor: "start" },
  { from: "rules", to: "reporter", label: "판정(DB)", pts: [[810, 388], [810, 440]], lx: 818, ly: 418, anchor: "start", dashed: true },
  { from: "evidence", to: "reporter", label: "증적 분석(analyst)", pts: [[880, 235], [930, 235], [930, 535], [890, 535]], lx: 922, ly: 296, anchor: "end", dashed: true },
  { from: "operator", to: "reviewer", label: "발견 제안", pts: [[560, 330], [560, 440]], lx: 568, ly: 400, anchor: "start", dashed: true },
  { from: "strategist", to: "reviewer", label: "발견 제안", pts: [[60, 330], [60, 648], [520, 648], [520, 630]], lx: 290, ly: 641, dashed: true },
  { from: "reviewer", to: "reporter", label: "판정(DB)", pts: [[640, 535], [730, 535]], lx: 685, ly: 527 },
];

export default function AgentsPage() {
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [runs, setRuns] = useState<RunRow[]>([]);
  const [runId, setRunId] = useState("");
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 미리보기: 실제 진단 데이터와 무관하게 상태를 직접 골라 캐릭터 모양만 확인한다(서버·DB 호출 없음).
  const [preview, setPreview] = useState(false);
  const [manual, setManual] = useState<Record<string, string>>({});
  const [cycling, setCycling] = useState(false);
  const [paused, setPaused] = useState(false);
  // 그래프를 화면(가로·세로)에 한 번에 들어오도록 축소한다(확대는 안 함).
  const wrapRef = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(1);
  const ready = status !== null;
  useEffect(() => {
    const fit = () => {
      const el = wrapRef.current;
      if (!el) return;
      const top = el.getBoundingClientRect().top + window.scrollY;
      const k = Math.min(1, el.clientWidth / W, (window.innerHeight - top - 16) / H);
      setScale(Math.max(0.4, k));
    };
    fit();
    window.addEventListener("resize", fit);
    const t = setTimeout(fit, 300); // 상단 배너 등이 늦게 나타나 위치가 바뀌는 경우
    return () => { window.removeEventListener("resize", fit); clearTimeout(t); };
  }, [runs.length, ready]);

  useEffect(() => {
    if (!cycling || !manifest) return;
    let i = 0;
    const id = setInterval(() => {
      i += 1;
      setManual({
        ...Object.fromEntries(NODES.map((n) => {
          const st = Object.keys(manifest.agents[n.sprite].states);
          return [n.key, st[i % st.length]];
        })),
        ...Object.fromEntries(BOXES.map((b) => [b.key, BOX_STATES[i % BOX_STATES.length]])),
      });
    }, 3000);
    return () => clearInterval(id);
  }, [cycling, manifest]);

  useEffect(() => {
    fetch(`${BASE}manifest.json`).then((r) => r.json()).then(setManifest).catch((e) => setError(String(e)));
    api
      .get<{ runs: RunRow[] }>("/api/runs?sort=created_at&order=desc&limit=30&tests=hide")
      .then((r) => {
        setRuns(r.runs);
        setRunId((cur) => cur || (r.runs.find((x) => x.status === "RUNNING") ?? r.runs[0])?.id || "");
      })
      .catch((e) => setError(e.message));
  }, []);

  const load = useCallback(() => {
    if (!runId) return;
    api
      .get<AgentStatus>(`/api/runs/${runId}/agent-status`)
      .then((s) => { setStatus(s); setError(null); })
      .catch((e) => setError(e.message));
  }, [runId]);
  useEffect(load, [load]);
  usePolling(load, 3000, !!runId && !preview);

  const stateOf = (key: string) => (preview ? manual[key] ?? "IDLE" : status?.agents[key]?.state ?? "IDLE");

  return (
    <main className="mx-auto w-full max-w-[1100px] space-y-3 p-4">
      <h1 className="text-lg font-semibold">에이전트 상태</h1>
      <p className="text-sm text-muted">
        선택한 진단의 DB 기록을 3초마다 읽어 역할별 상태를 캐릭터로 보여 줍니다. “후보 발견”은 확정 취약점이 아니고, “완료”는 모든 영역 검증 완료가 아닙니다.
      </p>
      <p className="text-xs text-faint">
        역할 구성은 계획서 섹션 S1(목표 구조)을 따릅니다. 화살표 = 코드의 호출·데이터 흐름(점선은 이벤트·제안·미구현 역할이 낀 간접 경로). 캐릭터 = LLM 역할, 이름 상자 = LLM 이 아닌 Python 코드·함수(점선 상자는 미구현).
        사람의 검토·승인은 그래프 밖이며, 보고서는 승인 전까지 초안입니다.
      </p>
      {error && <Banner onClose={() => setError(null)}>{error}</Banner>}

      <div className="flex flex-wrap items-center gap-3">
        <button
          onClick={() => { setPreview((v) => !v); setCycling(false); }}
          className={`rounded-md border px-3 py-1.5 text-sm ${preview ? "border-accent text-accent" : "border-line text-muted"}`}
        >
          {preview ? "미리보기 끄기" : "미리보기(테스트)"}
        </button>
        <button onClick={() => setPaused((v) => !v)} className="rounded-md border border-line px-3 py-1.5 text-sm text-muted">
          {paused ? "애니메이션 재생" : "애니메이션 일시정지"}
        </button>
        {preview && (
          <button onClick={() => setCycling((v) => !v)} className="rounded-md border border-line px-3 py-1.5 text-sm text-muted">
            {cycling ? "순환 정지" : "전체 상태 순환(3초)"}
          </button>
        )}
        {preview && <span className="text-sm text-warn">미리보기 — 실제 진단 상태가 아닙니다</span>}
        <select value={runId} onChange={(e) => { setRunId(e.target.value); setStatus(null); }} className={inputCls} aria-label="진단 선택">
          {runs.map((r) => (
            <option key={r.id} value={r.id}>{r.run_code ?? r.id.slice(0, 8)} · {r.status}</option>
          ))}
        </select>
        {!preview && status && (
          <span className="text-sm text-muted">
            진단 상태 {status.run.status}{status.loop_running ? " · 루프 실행 중" : ""}{status.killed ? " · 중지됨" : ""}
            {status.layout ? ` · 구성 ${status.layout}` : ""}
          </span>
        )}
      </div>

      {!preview && !runs.length && !error ? (
        <Empty title="표시할 진단이 없습니다." />
      ) : (
        <div ref={wrapRef} className="w-full">
          <div className="relative mx-auto" style={{ width: W * scale, height: H * scale }}>
            <div className="absolute left-0 top-0 origin-top-left" style={{ width: W, height: H, transform: `scale(${scale})` }}>
              <svg className="absolute inset-0" width={W} height={H} aria-hidden>
                <defs>
                  <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M0,0 L10,5 L0,10 z" fill="context-stroke" />
                  </marker>
                </defs>
                {EDGES.map((e) => {
                  const s = stateOf(e.from);
                  const active = s !== "IDLE" && s !== "KILLED";
                  return (
                    <g key={e.from + e.to} style={{ stroke: active ? "var(--accent)" : "var(--faint)", color: active ? "var(--accent)" : "var(--muted)" }}>
                      <polyline points={e.pts.map((q) => q.join(",")).join(" ")} fill="none" strokeWidth={active ? 2.5 : 1.5}
                        strokeDasharray={e.dashed || active ? "6 5" : undefined} className={active && !paused ? "boo-flow" : undefined}
                        markerEnd="url(#arr)" markerStart={e.both ? "url(#arr)" : undefined} />
                      <text x={e.lx} y={e.ly} textAnchor={e.anchor ?? "middle"} fontSize="12" fill="currentColor" stroke="var(--canvas)" strokeWidth="4"
                        paintOrder="stroke" strokeLinejoin="round">{e.label}</text>
                    </g>
                  );
                })}
              </svg>
              {BOXES.map((b) => {
                const unimpl = status?.agents[b.key]?.state === null && !preview;
                const cur = stateOf(b.key);
                const active = !unimpl && cur !== "IDLE" && cur !== "KILLED";
                return (
                  <div
                    key={b.key}
                    className={`absolute flex flex-col items-center justify-center rounded-md border px-2 text-center ${b.dashed ? "border-dashed" : ""} ${active ? "border-accent bg-surface" : "border-line bg-surface"}`}
                    style={{ width: b.w, height: BOX_H, left: b.pos[0] - b.w / 2, top: b.pos[1] - BOX_H / 2 }}
                    title={status?.agents[b.key]?.basis}
                  >
                    <div className="text-[13px] font-medium leading-tight">{b.name}</div>
                    <div className="text-[11px] leading-tight text-faint">{b.dashed ? b.sub : `${b.sub} · ${STATE_KO[cur] ?? cur}`}</div>
                  </div>
                );
              })}
              {NODES.map((n) => {
                const states = manifest?.agents[n.sprite]?.states;
                const cur = stateOf(n.key);
                const info = states && (states[cur] ?? states.IDLE);
                const basis = status?.agents[n.key]?.basis;
                return (
                  <div
                    key={n.key}
                    className={`absolute flex flex-col items-center gap-0.5 rounded-lg border p-2 text-center border-line bg-surface`}
                    style={{ width: NW, height: NH, left: n.pos[0] - NW / 2, top: n.pos[1] - NH / 2 }}
                    title={basis}
                  >
                    <div
                      key={info?.sprite}
                      className="boo-sprite"
                      role="img"
                      aria-label={`${n.name}: ${info?.label ?? "확인 중"}`}
                      style={info ? { backgroundImage: `url(${BASE}${info.sprite})`, animationPlayState: paused ? "paused" : "running" } : undefined}
                    />
                    <div className="text-[13px] font-medium leading-tight">{n.name}</div>
                    {preview && states ? (
                      <select
                        value={cur}
                        onChange={(e) => { setCycling(false); setManual((m) => ({ ...m, [n.key]: e.target.value })); }}
                        className={`${inputCls} !px-1 !py-1 text-xs`}
                        aria-label={`${n.name} 상태 선택`}
                      >
                        {Object.entries(states).map(([k, v]) => <option key={k} value={k}>{k} · {v.label}</option>)}
                      </select>
                    ) : (
                      <div className="text-xs text-muted">{info?.label ?? "…"}</div>
                    )}
                    <div className="text-[11px] leading-tight text-faint">{n.note}</div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
