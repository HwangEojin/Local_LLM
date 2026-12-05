"""에이전트 구조 변경(UPGRADE_PLAN.md 섹션 S, S4) 효과 측정 하네스.

같은 대상·같은 모델·같은 시간 예산으로 구성(arm)별 실행을 차례로 돌리고 지표를 표로 낸다. 나빠지는 구성은 채택하지 않는다.
실제 진단 요청을 보내므로 **허가된 대상만** 쓴다(config/scope.json 에 있는 target_id). 사용 예(저장소 루트에서):

  python scripts/bench.py --target baseline-demo --operator bench --timeout-s 1800 [--arms classic0,s1_3]
                          [--truth data/bench/baseline-truth.json] [--llm-profile 이름] [--verifier-model ollama:모델]

--truth: [{"vuln_class": "SQLI", "contains": "/level1"}, ...] — 알려진 취약점 목록(없으면 재현율·정밀도는 계산하지 않고
발견 상태별 개수만 낸다 — 오탐은 사람이 판정해야 한다). 결과는 data/bench/<시각>.json 과 표로 남는다.
"""
import argparse
import dataclasses
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from diagnostic_workbench import config, coordinator, db, runs  # noqa: E402

# 구성: 설정 스위치만 다르다(모델·대상·예산은 같다). 이름은 UPGRADE_PLAN S4 의 비교 항목과 같다.
ARMS = {
    "classic0": dict(agent_layout="classic", coverage_reviews_max=0, worker_findings=False, hypotheses=False),
    "s1_3": dict(agent_layout="classic", coverage_reviews_max=2, worker_findings=True, hypotheses=False),
    "s1_4": dict(agent_layout="classic", coverage_reviews_max=2, worker_findings=True, hypotheses=True),
    "operator": dict(agent_layout="operator", coverage_reviews_max=2, worker_findings=True, hypotheses=True),
}


def metrics(conn, run_id) -> dict:
    one = lambda sql: conn.execute(sql, (run_id,)).fetchone()  # noqa: E731
    run = one("SELECT status, stop_reason, started_at, ended_at, "
              "EXTRACT(EPOCH FROM (COALESCE(ended_at, now()) - started_at)) AS secs FROM runs WHERE id=%s")
    assets = one("SELECT count(*) AS n FROM run_assets WHERE run_id=%s")["n"]
    touched = one("SELECT count(DISTINCT asset_id) AS n FROM tool_invocations WHERE run_id=%s")["n"]
    findings = conn.execute(
        "SELECT vuln_class, verification, status, title, locator FROM findings WHERE run_id=%s AND duplicate_of IS NULL",
        (run_id,)).fetchall()
    by_state = lambda sql: {r["k"]: r["n"] for r in conn.execute(sql, (run_id,)).fetchall()}  # noqa: E731
    return {
        "run_status": run["status"], "stop_reason": run["stop_reason"], "seconds": int(run["secs"] or 0),
        "tool_calls": one("SELECT count(*) AS n FROM tool_invocations WHERE run_id=%s")["n"],
        "distinct_tools": one("SELECT count(DISTINCT tool) AS n FROM tool_invocations WHERE run_id=%s")["n"],
        "llm_calls": one("SELECT count(*) AS n FROM model_calls WHERE run_id=%s")["n"],
        "llm_calls_by_purpose": by_state("SELECT purpose AS k, count(*) AS n FROM model_calls WHERE run_id=%s GROUP BY 1"),
        "evidence": one("SELECT count(*) AS n FROM evidence WHERE run_id=%s")["n"],
        "assets": assets, "assets_touched": touched,
        "findings_by_verification": by_state(
            "SELECT verification||'/'||status AS k, count(*) AS n FROM findings WHERE run_id=%s "
            "AND duplicate_of IS NULL GROUP BY 1"),
        "hypotheses": by_state("SELECT state AS k, count(*) AS n FROM exploration_nodes WHERE run_id=%s "
                               "AND kind='hypothesis' GROUP BY 1"),
        "coverage_reviews": one("SELECT count(*) AS n FROM audit_events WHERE run_id=%s AND event='coverage_review'")["n"],
        "task_stop_reasons": by_state("SELECT details->>'reason' AS k, count(*) AS n FROM audit_events WHERE run_id=%s "
                                      "AND event='task_steps_finished' GROUP BY 1"),
        "_findings": [dict(f) for f in findings],
    }


def score(findings: list[dict], truth: list[dict]) -> dict:
    """알려진 취약점 대비 재현율, 그리고 어떤 알려진 취약점에도 안 맞는 발견 수(오탐 후보 — 사람이 확인)."""
    live = [f for f in findings if f["status"] in ("CONFIRMED", "NEEDS_REVIEW", "OPEN")]
    hit = lambda f, t: f["vuln_class"] == t["vuln_class"] and t.get("contains", "") in json.dumps(f["locator"])  # noqa: E731
    found = [t for t in truth if any(hit(f, t) for f in live)]
    extra = [f for f in live if not any(hit(f, t) for t in truth)]
    return {"truth_total": len(truth), "truth_found": len(found), "recall": round(len(found) / len(truth), 2) if truth else None,
            "unmatched_findings": len(extra)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True)
    ap.add_argument("--operator", required=True)
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--timeout-s", type=int, default=1800, help="구성마다 같은 벽시계 예산")
    ap.add_argument("--truth")
    ap.add_argument("--llm-profile")
    ap.add_argument("--verifier-model")
    ap.add_argument("--home")
    a = ap.parse_args()
    arms = [x for x in a.arms.split(",") if x]
    if bad := [x for x in arms if x not in ARMS]:
        sys.exit(f"알 수 없는 구성: {bad} (가능: {list(ARMS)})")
    truth = json.loads(Path(a.truth).read_text(encoding="utf-8")) if a.truth else None
    cfg0 = config.load(a.home)
    conn = db.connect(cfg0.dsn)
    db.require_migrated(conn, cfg0.migrations_dir)
    results = {}
    for arm in arms:
        cfg = dataclasses.replace(cfg0, **ARMS[arm])
        run = runs.create_run(conn, cfg, [a.target], a.operator, checklist_id=None, use_llm=True,
                              budget=config.validate_budget({"timeout_s": a.timeout_s}),
                              llm_profile=a.llm_profile, verifier_model=a.verifier_model,
                              goal_text=f"[bench:{arm}] 자율 진단")
        conn.commit()
        print(f"[{arm}] 실행 {run['run_code']} 시작", flush=True)
        t0 = time.monotonic()
        try:
            coordinator.run_loop(cfg, conn, run, log=lambda *x, **k: None)
        except Exception as e:  # 한 구성이 죽어도 나머지는 계속 — 실패 자체가 결과다
            conn.rollback()
            print(f"[{arm}] 오류: {e}", file=sys.stderr)
        m = metrics(conn, run["id"])
        m["wall_s"] = int(time.monotonic() - t0)
        m["run_code"] = run["run_code"]
        if truth is not None:
            m["score"] = score(m["_findings"], truth)
        results[arm] = m
    out = Path(cfg0.home) / "data" / "bench"
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{time.strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(json.dumps({"target": a.target, "timeout_s": a.timeout_s, "arms": results}, ensure_ascii=False,
                               indent=1, default=str), encoding="utf-8")
    cols = ["run_status", "stop_reason", "seconds", "tool_calls", "llm_calls", "evidence", "assets_touched",
            "coverage_reviews"]
    print("\n구성 | " + " | ".join(cols) + " | 발견(검증/상태) | 가설 | 재현율")
    for arm, m in results.items():
        print(f"{arm} | " + " | ".join(str(m[c]) for c in cols) + f" | {m['findings_by_verification']} | {m['hypotheses']} | "
              f"{m.get('score', {}).get('recall', '-')}")
    print(f"\n상세: {path}")


if __name__ == "__main__":
    main()
