"""W5(ALREADY_TRIED 접기)·X16 ②(STEP_LOG 오래된 단계 압축) — DB 없이 확인."""
import unittest

from diagnostic_workbench import explore, worker


def _row(tool, args, target="t1"):
    return {"payload": {"tool": tool, "args": args, "target_id": target}}


class FoldTriedTest(unittest.TestCase):
    def test_same_request_with_different_headers_folds(self):
        rows = [_row("http.request", {"url": "http://a/", "headers": {"X": str(i)}}) for i in range(5)]
        out = explore.fold_tried(rows)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["count"], 5)

    def test_different_target_or_url_kept_apart(self):
        out = explore.fold_tried([_row("http.request", {"url": "http://a/"}), _row("http.request", {"url": "http://b/"}),
                                  _row("http.request", {"url": "http://a/"}, target="t2")])
        self.assertEqual(len(out), 3)

    def test_capped_to_most_recent(self):
        rows = [_row("net.x", {"i": i}) for i in range(explore.TRIED_MAX + 25)]
        out = explore.fold_tried(rows)
        self.assertEqual(len(out), explore.TRIED_MAX)
        self.assertEqual(out[0]["args"], {"i": 0})  # 입력이 최신순이므로 앞쪽이 남는다


class CompactStepLogTest(unittest.TestCase):
    def test_old_steps_lose_excerpt_recent_keep_it(self):
        log = [{"step": i, "tool": "t", "args": {"i": i}, "success": True, "evidence_id": f"e{i}",
                "excerpt": "BODY", "rationale": "why"} for i in range(1, 11)]
        out = worker._compact_step_log(log)
        self.assertEqual(len(out), 10)
        self.assertNotIn("excerpt", out[0])
        self.assertEqual(out[0]["args"], {"i": 1})  # 반복 금지 판단용 인자는 남는다
        self.assertEqual(out[-1]["excerpt"], "BODY")
        self.assertIn("excerpt", log[0])  # 원본은 건드리지 않는다


if __name__ == "__main__":
    unittest.main()
