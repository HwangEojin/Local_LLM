"""S2-5 Dispatcher: 정체로 INCONCLUSIVE 가 된 가설을 새 작업으로 재배정(operator 레이아웃만, 가설당 DISPATCH_MAX 회)."""
import dataclasses
import json
import unittest

from audit.models import ConfigError
from diagnostic_workbench import config, db, dispatcher, hypotheses, runs


class DispatcherTest(unittest.TestCase):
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

    def _inconclusive_hypothesis(self):
        run = runs.create_run(self.conn, self.cfg, ["baseline-demo"], "pytest-disp", checklist_id=None, use_llm=True)
        self.addCleanup(self.conn.commit)
        asset = self.conn.execute("SELECT asset_id FROM run_assets WHERE run_id=%s", (run["id"],)).fetchone()["asset_id"]
        intent = self.conn.execute(
            "INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','llm',%s) RETURNING id",
            (run["id"], db.masked({"tool": "test.probe", "args": {}}))).fetchone()["id"]
        self.conn.execute("INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, "
                          "idempotency_key, reason, payload, status, max_attempts) VALUES "
                          "(%s,'exploration',%s,%s,80,'k1','가설 확인','{\"tool\":\"test.probe\",\"args\":{}}','SUCCEEDED',1)",
                          (run["id"], intent, asset))
        h = hypotheses.add(self.conn, run["id"], vuln_class="XSS", statement="x", asset_id=asset, intent_id=intent)
        hypotheses.transition(self.conn, run["id"], h, "TESTING")
        hypotheses.transition(self.conn, run["id"], h, "INCONCLUSIVE")
        return run, h

    def _ctx(self, run, layout):
        ctx = runs.build_context(self.cfg, self.conn, run)
        ctx.cfg = dataclasses.replace(self.cfg, agent_layout=layout)
        return ctx

    def _count(self, run):
        return self.conn.execute("SELECT count(*) AS n FROM backlog_items WHERE run_id=%s AND "
                                 "idempotency_key LIKE 'redispatch:%%'", (run["id"],)).fetchone()["n"]

    def test_classic_does_nothing(self):
        run, _ = self._inconclusive_hypothesis()
        self.assertEqual(dispatcher.redispatch(self._ctx(run, "classic")), 0)
        self.assertEqual(self._count(run), 0)

    def test_operator_redispatches_once_with_fresh_item(self):
        run, h = self._inconclusive_hypothesis()
        ctx = self._ctx(run, "operator")
        self.assertEqual(dispatcher.redispatch(ctx), 1)
        item = self.conn.execute("SELECT status, payload, priority FROM backlog_items WHERE run_id=%s AND "
                                 "idempotency_key LIKE 'redispatch:%%'", (run["id"],)).fetchone()
        self.assertEqual((item["status"], item["payload"]["tool"]), ("PENDING", "test.probe"))
        self.assertEqual(dispatcher.redispatch(ctx), 0)  # 가설당 DISPATCH_MAX 회
        self.assertEqual(self._count(run), dispatcher.DISPATCH_MAX)
        # 새 작업이 시작되면 같은 가설이 INCONCLUSIVE -> TESTING 으로 다시 이어진다
        new_intent = self.conn.execute("SELECT exploration_node_id FROM backlog_items WHERE run_id=%s AND "
                                       "idempotency_key LIKE 'redispatch:%%'", (run["id"],)).fetchone()["exploration_node_id"]
        hypotheses.start_for_task(self.conn, run["id"], new_intent)
        self.assertEqual(self.conn.execute("SELECT state FROM exploration_nodes WHERE id=%s", (h,)).fetchone()["state"],
                         "TESTING")
