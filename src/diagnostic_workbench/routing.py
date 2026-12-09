"""X2: 신호 라우터 — 타입 있는 관찰(X14)에서 프로브 작업(X1)을 **LLM 호출 없이** 배정한다.

새 fact 에 매개변수가 있는 GET 엔드포인트 관찰이 있으면 (엔드포인트, 매개변수) 마다 프로브 작업 하나를 백로그에
넣는다. 정책 판정은 `planner._admit` 이 그대로 한다(여기서는 PENDING 으로 넣을 뿐). `idempotency_key` 가
엔드포인트·매개변수 키라 같은 지점은 다시 만들지 않는다. 프로브가 만든 fact(`payload.probe`)에서는 다시 만들지 않는다.
LLM planner 는 이 규칙이 다루지 않는 곳만 맡는다.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from psycopg.types.json import Jsonb

from . import db, probes

_PRIORITY = 60  # 탐색 제안(80)·재배정(70)보다 먼저 — 규칙으로 정한 일이라
_PRIORITY_ID = 55  # Y4: 식별자 매개변수(IDOR·SQLi 후보)는 더 먼저
PER_CYCLE_MAX = 10  # 한 계획 주기에 만드는 프로브 작업 상한(큐가 한꺼번에 불어나지 않게)


def route(ctx) -> int:
    conn, run_id, made = ctx.conn, ctx.run["id"], 0
    rows = conn.execute(
        "SELECT n.payload, e.asset_id FROM exploration_nodes n "
        "JOIN exploration_anchors an ON an.node_id = n.id AND an.evidence_id IS NOT NULL "
        "JOIN evidence e ON e.id = an.evidence_id "
        "WHERE n.run_id=%s AND n.kind='fact' AND n.payload ? 'observations' AND NOT (n.payload ? 'probe') "
        "ORDER BY n.created_at", (run_id,)).fetchall()
    for r in rows:
        for o in r["payload"]["observations"]:
            if o.get("type") != "endpoint" or o.get("method") != "GET" or not o.get("url"):
                continue
            u = urlsplit(o["url"])
            for param in probes.pick_params(o):
                key = f"probe:{u.scheme}://{u.netloc}{u.path}:{param}"
                if made >= PER_CYCLE_MAX:
                    return made
                if conn.execute("SELECT 1 FROM backlog_items WHERE run_id=%s AND idempotency_key=%s",
                                (run_id, key)).fetchone():
                    continue
                calls = probes.build(o["url"], param, o.get("session"))
                intent = conn.execute(
                    "INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','planner',%s) "
                    "RETURNING id",
                    (run_id, db.masked({"rationale": f"매개변수 '{param}' 결정론 프로브(SQLI·XSS·SSTI)",
                                        "expected_evidence": "베이스라인과 변형 응답 비교",
                                        "stop_condition": "신호 확정 또는 변형 소진", "vuln_class": "INJECTION",
                                        "origin": "router"}))).fetchone()["id"]
                conn.execute("INSERT INTO exploration_anchors (node_id, asset_id) VALUES (%s,%s)",
                             (intent, r["asset_id"]))
                conn.execute(
                    "INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, idempotency_key, "
                    "reason, payload, max_attempts) VALUES (%s,'exploration',%s,%s,%s,%s,%s,%s,1)",
                    (run_id, intent, r["asset_id"], _PRIORITY_ID if param in (o.get("id_params") or []) else _PRIORITY, key, f"라우터: {u.path} ?{param} 프로브"[:300],
                     Jsonb({"tool": "http.request", "args": calls[0], "probe": {"param": param, "calls": calls}})))
                made += 1
    if made:
        db.audit(conn, run_id, "probes_routed", {"count": made})
    return made
