"""작업 루프의 '거의 같은 요청'(헤더만 다른 http.request) 반복 차단과 부트스트랩 프로브의 읽기 전용 판정."""
import unittest

from audit.models import ToolOutput, ToolSpec
from diagnostic_workbench import worker
from tests.unit.test_task_steps import TaskStepsTest, _SeqLLM


def _spec(name, read_only):
    return ToolSpec(name, read_only, {}, {}, lambda a: ToolOutput(b"x", "t/1"))


class NearRepeatTest(TaskStepsTest):
    def test_header_only_variants_stop_after_limit(self):
        steps = [{"tool": "http.request", "args": {"url": "http://t/", "headers": {"X-A": str(i)}}, "rationale": "x"}
                 for i in range(8)]
        ctx, it, run = self._setup(_SeqLLM(steps))
        ctx.registry["http.request"] = _spec("http.request", False)
        worker._run_exploration(ctx, it, None)
        self.assertEqual(self._finish_reason(run, it), "near_repeat")
        self.assertEqual(sum(1 for s in self._steps(it) if s[1] == "http.request"), worker.NEAR_REPEAT_MAX)

    def test_different_urls_are_not_near_repeats(self):
        steps = [{"tool": "http.request", "args": {"url": f"http://t/{i}"}, "rationale": "x"} for i in range(5)]
        ctx, it, run = self._setup(_SeqLLM(steps))
        ctx.registry["http.request"] = _spec("http.request", False)
        worker._run_exploration(ctx, it, None)
        self.assertEqual(self._finish_reason(run, it), "done")


class ReadCallTest(unittest.TestCase):
    def test_is_read_call(self):
        h = _spec("http.request", False)
        self.assertTrue(worker.is_read_call(_spec("x", True), {}))
        self.assertTrue(worker.is_read_call(h, {"url": "http://t/"}))
        self.assertTrue(worker.is_read_call(h, {"url": "http://t/", "method": "head"}))
        self.assertFalse(worker.is_read_call(h, {"url": "http://t/", "method": "POST"}))
        self.assertFalse(worker.is_read_call(h, {"url": "http://t/", "body": "a=1"}))
        self.assertFalse(worker.is_read_call(h, {"url": "http://t/", "raw": "GET / HTTP/1.1"}))
        self.assertFalse(worker.is_read_call(_spec("sqlmap.scan", False), {"url": "http://t/"}))


for _n in [n for n in dir(TaskStepsTest) if n.startswith("test_") and n not in NearRepeatTest.__dict__]:
    setattr(NearRepeatTest, _n, None)
del TaskStepsTest

if __name__ == "__main__":
    unittest.main()
