-- 0034: S2-4(UPGRADE_PLAN.md) — 탐색 그래프에 가설(hypothesis) 노드. 기존 노드·간선은 그대로.
-- state: OPEN -> TESTING -> SUPPORTED | REFUTED | INCONCLUSIVE (전이는 hypotheses.transition 하나로만).
ALTER TABLE exploration_nodes DROP CONSTRAINT exploration_nodes_kind_check;
ALTER TABLE exploration_nodes ADD CONSTRAINT exploration_nodes_kind_check
    CHECK (kind IN ('goal', 'intent', 'fact', 'question', 'finding', 'hypothesis'));
