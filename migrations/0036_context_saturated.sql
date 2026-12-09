-- W1: 입력 토큰이 num_ctx 에 거의 찬 LLM 호출 표시(프롬프트 앞부분이 잘렸을 가능성). num_ctx 를 설정한 프로파일에서만 판단한다.
ALTER TABLE model_calls ADD COLUMN context_saturated boolean NOT NULL DEFAULT false;
