-- 0035: 시간 기반 신호(UPGRADE_PLAN.md U) — 대조 응답이 없어 규칙만으로는 확정할 수 없는 신호를 사람 검토로 보내는
-- 판정 주체 값. RULE_CONFIRMED(대조까지 통과한 결정론적 규칙)와 구분한다.
ALTER TABLE findings DROP CONSTRAINT findings_verification_check;
ALTER TABLE findings ADD CONSTRAINT findings_verification_check CHECK (
    verification IN ('RULE_CONFIRMED', 'RULE_SUSPECTED', 'REVIEWER_CONFIRMED', 'LLM_CONFIRMED', 'LLM_PROPOSED'));
