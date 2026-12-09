"""X3·Y3·Y4·Y8: 보조 worker 스레드, 열린 작업 기준 계획, 승인 대기 재판정 생략, 우선순위. 실제 PostgreSQL."""
import json
import threading
import time
import unittest
from unittest import mock

from psycopg.types.json import Jsonb

from audit.models import ConfigError, ToolOutput, ToolSpec
from diagnostic_workbench import config, coordinator, db, explore, planner, runs


class ParallelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.cfg = config.load(None)
            cls.conn = db.connect(cls.cfg.dsn)
            db.require_migrated(cls.conn, cls.cfg.migrations_dir)
        except ConfigError as e:
            raise unittest.SkipTest(f"DB 연결/마이그레이션 불가: {e}") from None
        if "baseline-demo" not in {t["target_id"] for t in json.loads(
                (cls.cfg.home / "config" / "scope.json").read_text(encoding="utf-8"))["targets"]}:
            raise unittest.SkipTest("scope.json 에 baseline-demo 대상이 없음")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "conn"):
            cls.conn.close()

    def _run(self):
        run = runs.create_run(self.conn, self.cfg, ["baseline-demo"], "pytest-par", checklist_id=None, use_llm=True)
        self.addCleanup(self.conn.commit)
        return run

    def _item(self, run, n, status="READY", priority=80):
        asset = self.conn.execute("SELECT asset_id FROM run_assets WHERE run_id=%s", (run["id"],)).fetchone()["asset_id"]
        node = self.conn.execute("INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','llm','{}') "
                                 "RETURNING id", (run["id"],)).fetchone()["id"]
        return self.conn.execute(
            "INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, idempotency_key, reason, "
            "payload, max_attempts, status, policy_class) VALUES (%s,'exploration',%s,%s,%s,%s,'t',%s,1,%s,'ALLOW') RETURNING id",
            (run["id"], node, asset, priority, f"par-{n}-{node}", Jsonb({"tool": "test.slow", "args": {"n": n}}),
             status)).fetchone()["id"]

    def test_helper_threads_execute_ready_items_with_their_own_connection(self):
        run = self._run()
        ids = [self._item(run, i) for i in range(4)]
        self.conn.commit()
        seen = set()

        def slow(args):
            seen.add(threading.current_thread().name)
            time.sleep(0.15)
            return ToolOutput(b"{}", "t/1")
        real = runs.build_context

        def fake_build(cfg, conn, r):
            ctx = real(cfg, conn, r)
            ctx.registry["test.slow"] = ToolSpec("test.slow", True, {}, {}, slow)
            return ctx
        stop = threading.Event()
        ts = [threading.Thread(target=coordinator._helper_worker, name=f"w{i}",
                               args=(self.cfg, run, f"w{i}", False, time.monotonic() + 60, stop, lambda m: None))
              for i in range(2)]
        with mock.patch.object(coordinator, "build_context", fake_build):
            [t.start() for t in ts]
            end = time.monotonic() + 30
            while time.monotonic() < end:
                done = self.conn.execute("SELECT count(*) AS n FROM backlog_items WHERE id = ANY(%s) AND status='SUCCEEDED'",
                                         (ids,)).fetchone()["n"]
                self.conn.commit()
                if done == 4:
                    break
                time.sleep(0.1)
            stop.set()
            [t.join() for t in ts]
        self.assertEqual(done, 4)
        self.assertEqual(len(seen), 2)  # 두 스레드가 나눠 실행했다

    def test_approval_waiting_items_are_not_rechecked_without_approval_event(self):
        run = self._run()
        ctx = runs.build_context(self.cfg, self.conn, run)
        ctx.registry["test.slow"] = ToolSpec("test.slow", True, {}, {}, lambda a: ToolOutput(b"{}", "t/1"))
        item = self._item(run, 1, status="BLOCKED")
        self.conn.execute("UPDATE backlog_items SET policy_class='ALLOW_WITH_APPROVAL', blocked_reason='승인 대기' WHERE id=%s", (item,))
        planner._admit(ctx, recheck_approvals=False)
        self.assertEqual(self.conn.execute("SELECT status FROM backlog_items WHERE id=%s", (item,)).fetchone()["status"], "BLOCKED")
        planner._admit(ctx)  # 기본(승인 이벤트 있음) — 다시 판정해 풀린다
        self.assertEqual(self.conn.execute("SELECT status FROM backlog_items WHERE id=%s", (item,)).fetchone()["status"], "READY")
        self.assertIsNone(ctx.dns_cache)  # 주기를 넘겨 메모하지 않는다

    def test_untouched_asset_proposals_get_priority(self):
        run = self._run()
        asset = self.conn.execute("SELECT asset_id FROM run_assets WHERE run_id=%s", (run["id"],)).fetchone()["asset_id"]
        self.assertEqual(explore._proposal_priority(self.conn, run["id"], asset), 75)
        self.conn.execute("INSERT INTO tool_invocations (run_id, asset_id, tool, args, policy_decision, status) "
                          "VALUES (%s,%s,'t','{}','ALLOW','SUCCEEDED')", (run["id"], asset))
        self.assertEqual(explore._proposal_priority(self.conn, run["id"], asset), 80)


if __name__ == "__main__":
    unittest.main()
