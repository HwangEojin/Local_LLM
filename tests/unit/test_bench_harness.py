"""S4 측정 하네스(scripts/bench.py): 구성 스위치가 실제 Config 필드이고, 점수 계산이 맞는지만 확인한다(모델 호출 없음)."""
import dataclasses
import importlib.util
import unittest
from pathlib import Path

from diagnostic_workbench import config

_spec = importlib.util.spec_from_file_location("bench", Path(__file__).resolve().parents[2] / "scripts" / "bench.py")
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


class BenchHarnessTest(unittest.TestCase):
    def test_arm_switches_are_config_fields(self):
        names = {f.name for f in dataclasses.fields(config.Config)}
        for arm, sw in bench.ARMS.items():
            self.assertLessEqual(set(sw), names, arm)

    def test_score_recall_and_unmatched(self):
        truth = [{"vuln_class": "SQLI", "contains": "/l1"}, {"vuln_class": "XSS", "contains": "/l2"}]
        fnd = [{"vuln_class": "SQLI", "status": "CONFIRMED", "locator": {"path": "/l1"}},
               {"vuln_class": "CSRF", "status": "NEEDS_REVIEW", "locator": {"path": "/x"}},
               {"vuln_class": "XSS", "status": "REJECTED", "locator": {"path": "/l2"}}]
        self.assertEqual(bench.score(fnd, truth),
                         {"truth_total": 2, "truth_found": 1, "recall": 0.5, "unmatched_findings": 1})


if __name__ == "__main__":
    unittest.main()
