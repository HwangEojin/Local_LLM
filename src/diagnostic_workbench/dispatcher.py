"""Dispatcher(UPGRADE_PLAN.md S2-5): 정체로 INCONCLUSIVE 가 된 가설을 **새 컨텍스트의 작업**으로 다시 배정한다. LLM 을 쓰지 않는다.

operator 레이아웃에서만 동작한다. 같은 가설을 무한 반복하지 않도록(CLAUDE.md §6) 가설당 재배정은 DISPATCH_MAX 회까지다.
새 작업은 원래 작업과 같은 도구·인자를 쓰되 Operator 단계 기록이 비어 있는 새 작업이라 틀린 가정을 물려받지 않는다(XBOW 의 solver 교체 착안).
실행은 여전히 planner._admit 의 정책 판정을 거친다(여기서는 backlog 에 PENDING 으로 넣을 뿐).
"""
from psycopg.types.json import Jsonb

from . import db

DISPATCH_MAX = 1  # 가설 하나당 재배정 횟수(총 시도 = 1 + DISPATCH_MAX)
_PRIORITY = 70    # 새 제안(80)보다 먼저 — 이미 근거가 있는 가설이라


def redispatch(ctx) -> int:
    """INCONCLUSIVE 가설마다 새 작업을 만든다. 반환: 만든 작업 수."""
    if ctx.cfg.agent_layout != "operator" or not ctx.cfg.hypotheses:
        return 0
    conn, run_id, made = ctx.conn, ctx.run["id"], 0
    for h in conn.execute("SELECT id, payload FROM exploration_nodes WHERE run_id=%s AND kind='hypothesis' "
                          "AND state='INCONCLUSIVE' ORDER BY created_at", (run_id,)).fetchall():
        n = h["payload"].get("redispatches", 0)
        if n >= DISPATCH_MAX:
            continue
        last = conn.execute(  # 이 가설이 마지막으로 만든 의도와 그 작업
            "SELECT i.id AS intent_id, i.payload AS intent, b.id AS item_id, b.asset_id, b.reason, b.payload, b.status "
            "FROM exploration_edges e JOIN exploration_nodes i ON i.id=e.dst_id AND i.kind='intent' "
            "JOIN backlog_items b ON b.exploration_node_id=i.id WHERE e.src_id=%s AND e.rel='spawns' "
            "ORDER BY i.created_at DESC LIMIT 1", (h["id"],)).fetchone()
        if last is None or last["status"] not in ("SUCCEEDED", "FAILED", "NEEDS_REVIEW"):
            continue  # 아직 끝나지 않았거나 정책이 막은 작업은 다시 배정하지 않는다
        intent = conn.execute(
            "INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','planner',%s) RETURNING id",
            (run_id, db.masked({**last["intent"], "redispatch_of": str(last["intent_id"])}))).fetchone()["id"]
        conn.execute("INSERT INTO exploration_edges VALUES (%s,%s,'spawns')", (h["id"], intent))
        conn.execute("INSERT INTO exploration_anchors (node_id, asset_id) VALUES (%s,%s)", (intent, last["asset_id"]))
        conn.execute(
            "INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, idempotency_key, reason, "
            "payload, max_attempts) VALUES (%s,'exploration',%s,%s,%s,%s,%s,%s,1)",
            (run_id, intent, last["asset_id"], _PRIORITY, f"redispatch:{h['id']}:{n + 1}",
             ("재배정: " + last["reason"])[:300], Jsonb(last["payload"])))
        conn.execute("UPDATE exploration_nodes SET payload=%s WHERE id=%s",
                     (Jsonb({**h["payload"], "redispatches": n + 1}), h["id"]))
        db.audit(conn, run_id, "hypothesis_redispatched",
                 {"hypothesis": str(h["id"]), "previous_item": str(last["item_id"]), "attempt": n + 1})
        made += 1
    return made
