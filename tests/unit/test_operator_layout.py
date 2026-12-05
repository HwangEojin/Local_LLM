"""S2-5: agent_layout=operator — 제안에 vuln_class 필수, 새 응답 없는 단계 K번 연속이면 작업 종료, think 옵션 전달."""
import unittest
from unittest import mock

from audit import schemas
from audit.local_model import OllamaClient
from diagnostic_workbench import explore, worker
from tests.unit.test_task_steps import TaskStepsTest, _SeqLLM, ToolOutput, ToolSpec, json


class OperatorLayoutTest(TaskStepsTest):
    def _operator(self, ctx):  # cfg 는 클래스 전체가 공유하므로 테스트가 끝나면 되돌린다
        p = mock.patch.object(ctx.cfg, "agent_layout", "operator")
        p.start()
        self.addCleanup(p.stop)

    def test_classic_never_stops_for_stagnation(self):
        llm = _SeqLLM([{"tool": "test.same", "args": {"q": i}, "rationale": "x"} for i in range(6)])
        ctx, it, run = self._setup(llm)
        ctx.registry["test.same"] = ToolSpec("test.same", True, {}, {}, lambda a: ToolOutput(b"same", "t/1"))
        worker._run_exploration(ctx, it, None)
        self.assertEqual(self._finish_reason(run, it), "done")

    def test_operator_stops_after_k_steps_without_new_response(self):
        llm = _SeqLLM([{"tool": "test.same", "args": {"q": i}, "rationale": "x"} for i in range(10)])
        ctx, it, run = self._setup(llm)
        self._operator(ctx)
        ctx.registry["test.same"] = ToolSpec("test.same", True, {}, {}, lambda a: ToolOutput(b"same", "t/1"))
        worker._run_exploration(ctx, it, None)
        self.assertEqual(self._finish_reason(run, it), "stagnant")
        # 1단계(test.step1, 다른 응답) 뒤 test.same 첫 응답은 새 응답, 이후 4번 연속 같은 응답에서 종료
        self.assertEqual(len(self._steps(it)), 1 + 1 + worker.STAGNANT_STEPS)

    def test_operator_new_responses_keep_going(self):
        llm = _SeqLLM([{"tool": "test.var", "args": {"q": i}, "rationale": "x"} for i in range(6)])
        ctx, it, run = self._setup(llm)
        self._operator(ctx)
        ctx.registry["test.var"] = ToolSpec("test.var", True, {}, {}, lambda a: ToolOutput(
            json.dumps(a).encode(), "t/1"))
        worker._run_exploration(ctx, it, None)
        self.assertEqual(self._finish_reason(run, it), "done")

    def test_proposals_schema_requires_vuln_class_only_in_operator(self):
        cfg = mock.Mock()
        item = lambda sch: sch["properties"]["proposals"]["items"]  # noqa: E731
        cfg.agent_layout = "classic"
        self.assertNotIn("vuln_class", item(explore._proposals_schema(mock.Mock(cfg=cfg)))["required"])
        cfg.agent_layout = "operator"
        sch = explore._proposals_schema(mock.Mock(cfg=cfg))
        self.assertIn("vuln_class", item(sch)["required"])
        self.assertNotIn("vuln_class", item(explore.PROPOSALS)["required"])  # 원본은 그대로


class ThinkOptionTest(unittest.TestCase):
    def _sent(self, **extra):
        cfg = {"base_url": "http://127.0.0.1:11434", "model": "x", "timeout_s": 1, "max_request_bytes": 10**6,
               "max_response_bytes": 10**6, "max_retries": 0, **extra}
        c = OllamaClient(cfg)
        with mock.patch.object(c, "_request", return_value={"message": {"content": "{}"}}) as r:
            c.structured_chat([{"role": "user", "content": "hi"}], {"type": "object"}, "t")
        return r.call_args[0][1]

    def test_think_sent_only_when_configured(self):
        self.assertNotIn("think", self._sent())
        self.assertIs(self._sent(think=False)["think"], False)
        self.assertIs(self._sent(think=True)["think"], True)

    def test_profile_schema_accepts_think(self):
        self.assertEqual(schemas.validate({"name": "a", "kind": "ollama", "think": False}, schemas.LLM_PROFILE), [])


for _n in [n for n in dir(TaskStepsTest) if n.startswith("test_") and n not in OperatorLayoutTest.__dict__]:
    setattr(OperatorLayoutTest, _n, None)
del TaskStepsTest

if __name__ == "__main__":
    unittest.main()
