"""가설 원장(UPGRADE_PLAN.md S2-4): 'X 대상에 Y 종류 취약점이 있을 것' 같은 확인 대상을 노드로 남긴다.

가설은 LLM 의 주장일 뿐이라 상태 전이는 transition() 하나로만 하고, 결론(SUPPORTED/REFUTED)은 이 실행에 실제로
있는 증거 id 를 인용해야 한다(CLAUDE.md §9 의 증거 없는 결론 금지를 가설에도 적용). 실행 권한은 없다.
"""
from psycopg.types.json import Jsonb

from . import db

_NEXT = {"OPEN": {"TESTING", "INCONCLUSIVE"}, "TESTING": {"SUPPORTED", "REFUTED", "INCONCLUSIVE"},
         "INCONCLUSIVE": {"TESTING"}, "SUPPORTED": set(), "REFUTED": set()}
_NEEDS_EVIDENCE = {"SUPPORTED", "REFUTED"}


def add(conn, run_id, *, vuln_class, statement, asset_id, intent_id=None, basis_evidence_ids=(),
        depends_on=None, required_facts=()):
    """OPEN 가설을 만든다. intent_id 를 주면 그 의도를 만든 가설로 'spawns' 간선을 잇는다.
    depends_on(선행 가설 id)·required_facts(필요한 타입 있는 관찰)가 있으면 planner._admit 이 그것이 채워질 때까지
    이 가설의 작업을 BLOCKED 로 둔다(X9)."""
    node = conn.execute(
        "INSERT INTO exploration_nodes (run_id, kind, state, origin, payload) VALUES (%s,'hypothesis','OPEN','llm',%s) "
        "RETURNING id", (run_id, db.masked({"vuln_class": vuln_class, "statement": statement[:500],
                                            "basis_evidence_ids": [str(e) for e in basis_evidence_ids],
                                            **({"depends_on_hypothesis": str(depends_on)} if depends_on else {}),
                                            **({"required_facts": list(required_facts)} if required_facts else {}),
                                            }))).fetchone()["id"]
    conn.execute("INSERT INTO exploration_anchors (node_id, asset_id) VALUES (%s,%s)", (node, asset_id))
    if intent_id:
        conn.execute("INSERT INTO exploration_edges VALUES (%s,%s,'spawns')", (node, intent_id))
    return node


def transition(conn, run_id, node_id, new_state, evidence_ids=(), reason=""):
    """허용된 전이만 한다. 반환: 바뀌었으면 True. 잘못된 전이·증거 없는 결론은 바꾸지 않고 False(감사 기록)."""
    row = conn.execute("SELECT state, payload FROM exploration_nodes WHERE id=%s AND run_id=%s AND kind='hypothesis'",
                       (node_id, run_id)).fetchone()
    if row is None or new_state not in _NEXT.get(row["state"], ()):
        return False
    real = []
    if new_state in _NEEDS_EVIDENCE:
        real = sorted({str(r["id"]) for r in conn.execute(
            "SELECT id FROM evidence WHERE run_id=%s AND id = ANY(%s::uuid[])", (run_id, [str(e) for e in evidence_ids]))})
        if not real:
            db.audit(conn, run_id, "hypothesis_transition_rejected",
                     {"hypothesis": str(node_id), "to": new_state, "reason": "인용한 증거가 이 실행에 없음"})
            return False
    payload = {**row["payload"], "history": [*row["payload"].get("history", []),
                                              {"from": row["state"], "to": new_state, "evidence_ids": real,
                                               "reason": reason[:300]}]}
    conn.execute("UPDATE exploration_nodes SET state=%s, payload=%s WHERE id=%s", (new_state, Jsonb(payload), node_id))
    return True


def for_intent(conn, intent_id):
    """이 의도를 만든 가설 id 들."""
    return [r["src_id"] for r in conn.execute(
        "SELECT e.src_id FROM exploration_edges e JOIN exploration_nodes n ON n.id=e.src_id AND n.kind='hypothesis' "
        "WHERE e.dst_id=%s AND e.rel='spawns'", (intent_id,))]


def settle_after_task(conn, run_id, intent_id):
    """작업이 끝났을 때: 이 의도의 사실(fact) 증거를 인용한 발견이 있으면 SUPPORTED, 없으면 INCONCLUSIVE.
    REFUTED 는 자동으로 내리지 않는다(결정론적 반증 규칙이 없다 — 사람·검토 모델이 transition 으로만)."""
    evs = [str(r["evidence_id"]) for r in conn.execute(
        "SELECT an.evidence_id FROM exploration_edges e JOIN exploration_anchors an ON an.node_id=e.dst_id "
        "WHERE e.src_id=%s AND e.rel='yields' AND an.evidence_id IS NOT NULL", (intent_id,))]
    hit = evs and conn.execute("SELECT 1 FROM finding_evidence WHERE evidence_id = ANY(%s::uuid[]) LIMIT 1",
                               (evs,)).fetchone()
    for h in for_intent(conn, intent_id):
        if hit:
            transition(conn, run_id, h, "SUPPORTED", evs, "작업 결과 증거를 인용한 발견이 있음")
        else:
            transition(conn, run_id, h, "INCONCLUSIVE", (), "작업 종료 — 가설을 뒷받침하는 발견 없음")


def start_for_task(conn, run_id, intent_id):
    for h in for_intent(conn, intent_id):
        transition(conn, run_id, h, "TESTING")


def fact_matches(conn, run_id, spec: dict) -> bool:
    """spec={"type": 관찰 종류, ...키: 값} 와 맞는 관찰이 이 실행의 fact 에 있는지. 관찰은 Python 이 증거 원문에서 뽑은
    타입 있는 값(X14)이라 LLM 주장이 아니다. type 외의 키는 값이 같아야 한다(예: {"type":"redirect","offsite":true})."""
    want = {k: v for k, v in spec.items() if k != "type"}
    for r in conn.execute("SELECT payload->'observations' AS obs FROM exploration_nodes "
                          "WHERE run_id=%s AND kind='fact' AND payload ? 'observations' ORDER BY created_at DESC LIMIT 500",
                          (run_id,)):
        for o in r["obs"]:
            if o.get("type") == spec.get("type") and all(o.get(k) == v for k, v in want.items()):
                return True
    return False


def unmet(conn, run_id, intent_id) -> str | None:
    """이 의도를 만든 가설의 선행 조건이 아직 안 채워졌으면 사유, 채워졌거나 조건이 없으면 None(X9).
    선행 가설은 SUPPORTED 여야 하고, required_facts 는 전부 관찰로 존재해야 한다 — 판정은 Python 이 한다."""
    for h in for_intent(conn, intent_id):
        p = conn.execute("SELECT payload FROM exploration_nodes WHERE id=%s", (h,)).fetchone()["payload"]
        dep = p.get("depends_on_hypothesis")
        if dep:
            row = conn.execute("SELECT state FROM exploration_nodes WHERE id=%s AND run_id=%s AND kind='hypothesis'",
                               (dep, run_id)).fetchone()
            if row is None or row["state"] != "SUPPORTED":
                return f"선행 가설 {str(dep)[:8]} 이(가) 아직 SUPPORTED 가 아님({row['state'] if row else '없음'})"
        for spec in p.get("required_facts", []):
            if not fact_matches(conn, run_id, spec):
                return f"필요한 관찰 {spec} 이(가) 아직 없음"
    return None
