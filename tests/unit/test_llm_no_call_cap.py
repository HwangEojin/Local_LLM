"""S2-0: LLM 호출 수 상한 폐기 — 기록된 호출이 아무리 많아도 호출이 막히지 않는다(CLAUDE.md §5 자율 탐색 하드 리밋 없음)."""
import unittest
from unittest import mock

from audit.local_model import OllamaClient


class NoCallCapTest(unittest.TestCase):
    def test_call_not_blocked_by_past_call_count(self):
        storage = mock.Mock()
        storage.count_model_calls.return_value = 10**6
        cfg = {"base_url": "http://127.0.0.1:11434", "model": "x", "timeout_s": 1, "max_request_bytes": 10**6,
               "max_response_bytes": 10**6, "max_retries": 0}
        c = OllamaClient(cfg, storage=storage, run_id="r")
        with mock.patch.object(c, "_request", return_value={"message": {"content": '{"a": 1}'}}):
            out = c.structured_chat([{"role": "user", "content": "hi"}],
                                    {"type": "object", "properties": {"a": {"type": "integer"}}}, "explore")
        self.assertEqual(out, {"a": 1})
        storage.count_model_calls.assert_not_called()


if __name__ == "__main__":
    unittest.main()
