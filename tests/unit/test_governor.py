"""X3: 호스트별 거버너 — 간격·동시성·서킷 브레이커."""
import threading
import time
import unittest
from types import SimpleNamespace

from diagnostic_workbench import governor


class GovernorTest(unittest.TestCase):
    def setUp(self):
        governor.reset()
        self.addCleanup(governor.reset)

    def test_host_key_from_scope_args(self):
        spec = SimpleNamespace(scope_args={"url": "url"})
        self.assertEqual(governor.host_key(spec, {"url": "http://A.test:8080/x"}), "a.test:8080")
        self.assertEqual(governor.host_key(SimpleNamespace(scope_args={}), {}), "local")

    def test_interval_spaces_calls(self):
        t0 = time.monotonic()
        for _ in range(3):
            with governor.slot("h", 60):
                pass
        self.assertGreaterEqual(time.monotonic() - t0, 0.11)

    def test_inflight_cap(self):
        peak, cur, lock = [0], [0], threading.Lock()

        def run():
            with governor.slot("h", 0):
                with lock:
                    cur[0] += 1; peak[0] = max(peak[0], cur[0])
                time.sleep(0.05)
                with lock:
                    cur[0] -= 1
        ts = [threading.Thread(target=run) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertLessEqual(peak[0], governor.MAX_INFLIGHT)

    def test_breaker_opens_after_consecutive_failures_and_success_resets(self):
        for _ in range(governor.BREAKER_FAILS - 1):
            governor.report("h", False)
        governor.report("h", True)  # 성공하면 연속 실패가 끊긴다
        for _ in range(governor.BREAKER_FAILS):
            governor.report("h", False)
        with self.assertRaises(governor.GovernorDenied):
            with governor.slot("h", 0):
                self.fail("브레이커가 열려 있으면 송신하지 않는다")
        with governor.slot("other", 0):  # 다른 호스트는 영향 없음
            pass
        governor.report("local", False)  # 로컬 도구 실패는 세지 않는다
        for _ in range(10):
            governor.report("local", False)
        with governor.slot("local", 0):
            pass


if __name__ == "__main__":
    unittest.main()
