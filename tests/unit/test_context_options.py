"""W1: 프로파일 num_ctx·temperature·keep_alive 전달, 컨텍스트 포화 표시, 클라우드 태그 거부. W3: 도구 단위 절단."""
import unittest

from audit import local_model
from audit.models import ConfigError
from audit.local_model import OllamaClient

CFG = {"base_url": "http://127.0.0.1:11434", "model": "m", "timeout_s": 5, "max_request_bytes": 10**6,
       "max_response_bytes": 10**6, "max_retries": 0}


class _Store:
    def __init__(self):
        self.calls = []

    def record_model_call(self, *a, **kw):
        self.calls.append(kw)


class ContextOptionsTest(unittest.TestCase):
    def _run(self, cfg, prompt_tokens=10):
        store, sent = _Store(), []
        c = OllamaClient(cfg, storage=store, run_id=None)
        c._request = lambda path, body=None: (sent.append(body), {"message": {"content": "{}"},
                                                                 "prompt_eval_count": prompt_tokens})[1]
        c.structured_chat([{"role": "user", "content": "x"}], {"type": "object"}, "t")
        return sent[0], store.calls[0]

    def test_defaults_unchanged(self):
        body, _ = self._run(dict(CFG))
        self.assertEqual(body["options"], {"temperature": 0})
        self.assertNotIn("keep_alive", body)

    def test_profile_options_are_sent(self):
        body, _ = self._run({**CFG, "num_ctx": 65536, "temperature": 0.2, "keep_alive": "-1"})
        self.assertEqual(body["options"], {"temperature": 0.2, "num_ctx": 65536})
        self.assertEqual(body["keep_alive"], "-1")

    def test_context_saturated_flag(self):
        _, kw = self._run({**CFG, "num_ctx": 4096}, prompt_tokens=4000)
        self.assertTrue(kw.get("context_saturated"))
        _, kw = self._run({**CFG, "num_ctx": 4096}, prompt_tokens=100)
        self.assertNotIn("context_saturated", kw)

    def test_cloud_tag_rejected(self):
        for m in ("deepseek-v4-flash:cloud", "x-cloud"):
            with self.assertRaises(ConfigError):
                OllamaClient({**CFG, "model": m})
        OllamaClient({**CFG, "model": "qwen3.6:27b-q8_0"})  # 로컬 태그는 통과

    def test_tools_text_cuts_by_tool_not_mid_json(self):
        import json
        from diagnostic_workbench import explore
        tools = {"shell.run": {"a": 1}, **{f"mcp:x/t{i}": {"args_schema": "y" * 300} for i in range(20)}}
        text = explore._tools_text(tools, json.dumps, 1000)
        self.assertIn("shell.run", text)
        json.loads(text)  # 깨진 JSON 이 아니다


if __name__ == "__main__":
    unittest.main()
