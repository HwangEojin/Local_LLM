"""U: 시간 기반(블라인드) 신호와 OOB 상관 — 파싱·판정 단위 테스트, 정책 상한, 실제 DB 에서 finding 생성 경로."""
import json
import time
import unittest
from urllib.parse import quote

from audit import signals
from audit.models import ToolOutput, ToolSpec
from diagnostic_workbench import policy, worker
from tests.unit.test_task_steps import TaskStepsTest, _SeqLLM

TOKEN = "abcdefghij0123456789"
_PAYLOAD_HOST = f"{TOKEN}xyz.oob.example.test"


class TimeSignalUnitTest(unittest.TestCase):
    def test_time_probe_parsing(self):
        p = signals.time_probe
        self.assertEqual(p({"url": "http://t/?id=1' AND SLEEP(5)-- "}), ("SQLI", 5.0))
        self.assertEqual(p({"url": "http://t/?id=" + quote("1; select pg_sleep(3)")}), ("SQLI", 3.0))
        self.assertEqual(p({"body": "x'; WAITFOR DELAY '0:0:7'--"}), ("SQLI", 7.0))
        self.assertEqual(p({"url": "http://t/?c=" + quote("a; sleep 4")}), ("CMDI", 4.0))
        self.assertIsNone(p({"url": "http://t/?q=sleep+well"}))
        self.assertIsNone(p({"url": "http://t/?id=1"}))

    def test_time_key_ignores_delay_value(self):
        a, b = {"url": "http://t/?id=1 and sleep(5)"}, {"url": "http://t/?id=1 and sleep(0)"}
        self.assertEqual(signals.time_key(a), signals.time_key(b))
        self.assertNotEqual(signals.time_key(a), signals.time_key({"url": "http://t/?q=1 and sleep(5)"}))

    def test_verify_time_delay(self):
        v = signals.verify_time_delay
        self.assertFalse(v(5, 1.2, [(0, 0.3)]).matched)  # 지연에 못 미침
        self.assertTrue(v(5, 5.4, [(0, 0.3)]).strong)  # 대조 통과
        self.assertFalse(v(5, 5.4, [(0, 5.0)]).matched)  # 대조도 느림 — 서버가 원래 느림
        weak = v(5, 5.4, [])
        self.assertTrue(weak.matched and not weak.strong)  # 대조 없음 → 사람 검토
        self.assertTrue(v(5, 5.4, [(2, 2.3)]).strong)  # 더 짧은 지연 짝과 비교


def _http(delay_when):
    def run(args):
        if delay_when(args["url"]):
            time.sleep(1.05)
        return ToolOutput(b"HTTP/1.1 200 OK\r\n\r\nok", "t/1")
    return ToolSpec("http.request", False, {}, {"url": "url"}, run)


class TimeFindingTest(TaskStepsTest):
    def _step(self, ctx, it, n, tool, args):
        return worker._explore_step(ctx, it, None, n, tool, args)

    def _findings(self, run):
        return [(r["verification"], r["status"], r["vuln_class"]) for r in self.conn.execute(
            "SELECT verification, status, vuln_class FROM findings WHERE run_id=%s", (run["id"],)).fetchall()]

    def test_with_baseline_is_rule_confirmed(self):
        ctx, it, run = self._setup(_SeqLLM())
        ctx.registry["http.request"] = _http(lambda u: "sleep" in u)
        self._step(ctx, it, 2, "http.request", {"url": "http://localhost:9999/item?id=1"})
        self._step(ctx, it, 3, "http.request", {"url": "http://localhost:9999/item?id=1' and sleep(1)-- "})
        self.assertEqual(self._findings(run), [("RULE_CONFIRMED", "CANDIDATE", "SQLI")])

    def test_without_baseline_goes_to_review(self):
        ctx, it, run = self._setup(_SeqLLM())
        ctx.registry["http.request"] = _http(lambda u: "sleep" in u)
        self._step(ctx, it, 2, "http.request", {"url": "http://localhost:9999/item?id=1' and sleep(1)-- "})
        self.assertEqual(self._findings(run), [("RULE_SUSPECTED", "NEEDS_REVIEW", "SQLI")])

    def test_slow_server_is_not_a_finding(self):
        ctx, it, run = self._setup(_SeqLLM())
        ctx.registry["http.request"] = _http(lambda u: True)  # 대조 응답도 느림
        self._step(ctx, it, 2, "http.request", {"url": "http://localhost:9999/item?id=1"})
        self._step(ctx, it, 3, "http.request", {"url": "http://localhost:9999/item?id=1' and sleep(1)-- "})
        self.assertEqual(self._findings(run), [])

    def test_policy_denies_long_delay(self):
        ctx, it, run = self._setup(_SeqLLM())
        ctx.registry["http.request"] = _http(lambda u: False)
        d = policy.decide(ctx, "http.request", {"url": "http://localhost:9999/?id=1 and sleep(600)"}, it["asset_id"])
        self.assertEqual(d.decision, policy.DENY)
        ok = policy.decide(ctx, "http.request", {"url": "http://localhost:9999/?id=1 and sleep(5)"}, it["asset_id"])
        self.assertNotEqual(ok.decision, policy.DENY)

    def _oob_setup(self, poll_text):
        ctx, it, run = self._setup(_SeqLLM())
        ctx.registry["oob.new_payload"] = ToolSpec("oob.new_payload", True, {}, {}, lambda a: ToolOutput(
            json.dumps({"payload": _PAYLOAD_HOST, "server": "oob.example.test"}).encode(), "i/1"))
        ctx.registry["http.request"] = _http(lambda u: False)
        ctx.registry["oob.poll"] = ToolSpec("oob.poll", True, {}, {}, lambda a: ToolOutput(poll_text.encode(), "i/1"))
        self._step(ctx, it, 2, "oob.new_payload", {})
        self._step(ctx, it, 3, "http.request", {"url": f"http://localhost:9999/fetch?u=http://{_PAYLOAD_HOST}/x"})
        self._step(ctx, it, 4, "oob.poll", {})
        return run

    def test_oob_callback_with_token_confirms(self):
        run = self._oob_setup(json.dumps({"protocol": "dns", "full-id": _PAYLOAD_HOST}))
        self.assertEqual(self._findings(run), [("RULE_CONFIRMED", "CANDIDATE", "SSRF")])

    def test_oob_poll_without_token_is_not_a_finding(self):
        run = self._oob_setup(json.dumps({"protocol": "dns", "full-id": "zzzzzzzzzzzzzzzzzzzz.other.test"}))
        self.assertEqual(self._findings(run), [])


for _n in [n for n in dir(TaskStepsTest) if n.startswith("test_") and n not in TimeFindingTest.__dict__]:
    setattr(TimeFindingTest, _n, None)
del TaskStepsTest

if __name__ == "__main__":
    unittest.main()
