-- X21: 도구 호출 기록 확장. 이 단계를 고른 LLM 호출(W9·X15), 인자 해시, 상태 TIMEOUT/CANCELLED 허용.
ALTER TABLE tool_invocations ADD COLUMN model_call_id bigint REFERENCES model_calls(id);
ALTER TABLE tool_invocations ADD COLUMN args_sha256 text;
ALTER TABLE tool_invocations DROP CONSTRAINT tool_invocations_status_check;
ALTER TABLE tool_invocations ADD CONSTRAINT tool_invocations_status_check
    CHECK (status IN ('SKIPPED', 'SUCCEEDED', 'FAILED', 'TIMEOUT', 'CANCELLED'));
