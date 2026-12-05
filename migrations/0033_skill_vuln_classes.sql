-- 0033: S2-2(UPGRADE_PLAN.md) — 스킬에 취약점 분류 태그. 빈 배열 = 지금처럼 분류와 무관하게 항상 붙는다(하위 호환).
-- 값이 있으면, 의도(intent)에 vuln_class 가 있을 때 그 분류 태그를 가진 스킬만(태그 없는 스킬은 항상) 붙는다.
ALTER TABLE agent_skills ADD COLUMN vuln_classes text[] NOT NULL DEFAULT '{}';
