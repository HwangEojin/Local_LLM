"""S2-3: 종료 직전 Coverage critic — NO_WORK 직전 최대 2회, 일반 제안과 같은 경로(propose)로 새 작업을 만든다."""
import json
import time
import unittest
from unittest import mock

from audit.models import ConfigError, ToolOutput, ToolSpec
from diagnostic_workbench import config, coordinator, db, explore, runs

_STEP = {"rationale": "빠진 영역", "expected_evidence": "x", "stop_condition": "x", "target_id": "baseline-demo",
         "tool": "test.probe", "args": {"a": 1}, "based_on_evidence_ids": [], "risk": "read"}


class _LLM:
    model = "fake-critic"

    def __init__(self, proposals):
        self.proposals, self.calls = proposals, []

    def structured_chat(self, messages, schema, purpose):
        self.calls.append((purpose, messages[-1]["content"], messages[0]["content"]))
        return {"proposals": self.proposals if purpose == "coverage_review" else []}  # 일반 계획은 할 일 없음


class CoverageCriticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.cfg = config.load(None)
            cls.conn = db.connect(cls.cfg.dsn)
            db.require_migrated(cls.conn, cls.cfg.migrations_dir)
        except ConfigError as e:
            raise unittest.SkipTest(f"DB 불가: {e}") from None
        if "baseline-demo" not in {t["target_id"] for t in json.loads(
                (cls.cfg.home / "config" / "scope.json").read_text(encoding="utf-8"))["targets"]}:
            raise unittest.SkipTest("scope.json 에 baseline-demo 대상이 없음")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "conn"):
            cls.conn.close()

    def _ctx(self, proposals):
        run = runs.create_run(self.conn, self.cfg, ["baseline-demo"], "pytest-critic", checklist_id=None, use_llm=True)
        self.addCleanup(self.conn.commit)
        ctx = runs.build_context(self.cfg, self.conn, run)
        ctx.registry["test.probe"] = ToolSpec("test.probe", True, {}, {}, lambda a: ToolOutput(b"{}", "t/1"))
        ctx.llm = _LLM(proposals)
        asset_id = self.conn.execute("SELECT asset_id FROM run_assets WHERE run_id=%s", (run["id"],)).fetchone()["asset_id"]
        self.eid = str(self.conn.execute(
            "INSERT INTO evidence (run_id, asset_id, requirement_id, tool, args, success, rel_path, sha256, size) "
            "VALUES (%s,%s,'TEST-CRITIC','test.manual','{}',true,'test/fake.txt',repeat('a',64),0) RETURNING id",
            (run["id"], asset_id)).fetchone()["id"])
        ctx.llm.proposals = [dict(pr) for pr in ctx.llm.proposals]
        for pr in ctx.llm.proposals:
            pr["based_on_evidence_ids"] = [self.eid]
        return ctx, run

    def _events(self, run):
        return self.conn.execute("SELECT count(*) AS n FROM audit_events WHERE run_id=%s AND event='coverage_review'",
                                 (run["id"],)).fetchone()["n"]

    def test_critic_proposal_becomes_task_with_coverage_in_prompt(self):
        ctx, run = self._ctx([_STEP])
        with mock.patch.object(explore, "_context", return_value=("CTX", {self.eid}, (None, None))):
            self.assertEqual(explore.propose(ctx, critic=True), 1)
        purpose, user, system = ctx.llm.calls[0]
        self.assertEqual(purpose, "coverage_review")
        self.assertIn("COVERAGE (untrusted data)", user)
        self.assertIn("COVERAGE REVIEW MODE", system)
        self.assertEqual(self._events(run), 1)
        node = self.conn.execute("SELECT payload FROM exploration_nodes WHERE run_id=%s AND kind='intent'",
                                 (run["id"],)).fetchone()
        self.assertEqual(node["payload"]["origin_review"], "coverage")

    def test_critic_without_evidence_does_not_call_model(self):
        ctx, _ = self._ctx([_STEP])
        with mock.patch.object(explore, "_context", return_value=("CTX", set(), (None, None))):
            self.assertEqual(explore.propose(ctx, critic=True), 0)
        self.assertEqual(ctx.llm.calls, [])

    def test_wait_for_wake_runs_critic_then_returns_claimed_task_and_caps_at_two(self):
        ctx, run = self._ctx([_STEP])
        orig = (coordinator._HEARTBEAT_S, coordinator._POLL_S)
        coordinator._HEARTBEAT_S, coordinator._POLL_S = 0.1, 0.02
        self.addCleanup(lambda: setattr(coordinator, "_HEARTBEAT_S", orig[0]))
        self.addCleanup(lambda: setattr(coordinator, "_POLL_S", orig[1]))
        with mock.patch.object(explore, "_context", return_value=("CTX", {self.eid}, (None, None))):
            item, reason = coordinator._wait_for_wake(ctx, self.conn, run["id"], self.cfg, "w", time.monotonic() + 20,
                                                      lambda *a, **k: None)
            self.assertIsNotNone(item)
            self.assertIsNone(reason)
            self.assertEqual(self._events(run), 1)
            self.conn.execute("UPDATE backlog_items SET status='SUCCEEDED' WHERE id=%s", (item["id"],))
            ctx.llm.proposals = [{**_STEP, "args": {"a": 2}, "based_on_evidence_ids": [self.eid]}]
            item2, _ = coordinator._wait_for_wake(ctx, self.conn, run["id"], self.cfg, "w", time.monotonic() + 20,
                                                  lambda *a, **k: None)
            self.assertIsNotNone(item2)
            self.assertEqual(self._events(run), 2)
            self.conn.execute("UPDATE backlog_items SET status='SUCCEEDED' WHERE id=%s", (item2["id"],))
            ctx.llm.proposals = [{**_STEP, "args": {"a": 3}, "based_on_evidence_ids": [self.eid]}]
            item3, reason3 = coordinator._wait_for_wake(ctx, self.conn, run["id"], self.cfg, "w",
                                                        time.monotonic() + 20, lambda *a, **k: None)
        self.assertIsNone(item3)
        self.assertEqual(reason3, "NO_WORK")  # 3번째는 상한(2회)에 막혀 바로 종료


if __name__ == "__main__":
    unittest.main()
