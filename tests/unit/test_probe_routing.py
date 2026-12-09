"""X1·X2: 관찰 → 프로브 작업 자동 배정(LLM 없음) → 결정론 프로브 실행 → signals 판정으로 finding. 실제 PostgreSQL."""
import json
import unittest
from urllib.parse import parse_qsl, urlsplit

from psycopg.types.json import Jsonb

from audit.models import ConfigError, ToolOutput, ToolSpec
from diagnostic_workbench import config, db, planner, probes, routing, runs, worker


def _vulnerable(args):
    """id 값을 이스케이프 없이 그대로 반사하는 가짜 http.request."""
    val = dict(parse_qsl(urlsplit(args["url"]).query)).get("id", "")
    body = f"<html><body>item {val}</body></html>"
    return ToolOutput(f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}".encode(), "fake/1")


def _safe(args):
    return ToolOutput(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>fixed page</html>", "fake/1")


class ProbeBuildTest(unittest.TestCase):
    def test_build_baseline_then_variants_and_id_params_first(self):
        calls = probes.build("http://t.test/item?q=a&id=5", "id")
        self.assertEqual(calls[0]["url"], "http://t.test/item?q=a&id=5")
        self.assertEqual(len(calls), 1 + len(probes.PAYLOADS))
        self.assertTrue(all(c["method"] == "GET" for c in calls))
        self.assertIn("5%27+AND+%271%27%3D%271", calls[1]["url"])
        self.assertEqual(probes.pick_params({"id_params": ["id"], "param_names": ["id", "q", "a", "b", "c"]}), ["id", "q", "a"])


class ProbeRoutingTest(unittest.TestCase):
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

    def _ctx(self, executor):
        run = runs.create_run(self.conn, self.cfg, ["baseline-demo"], "pytest-probe", checklist_id=None, use_llm=True)
        self.addCleanup(self.conn.commit)
        ctx = runs.build_context(self.cfg, self.conn, run)
        ctx.registry["http.request"] = ToolSpec("http.request", True, {}, {}, executor)
        asset_id = next(iter(ctx.targets))
        node = self.conn.execute(
            "INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','llm',%s) RETURNING id",
            (run["id"], Jsonb({"rationale": "시드"}))).fetchone()["id"]
        item_id = self.conn.execute(
            "INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, idempotency_key, reason, "
            "payload, max_attempts, status, lease_until) VALUES (%s,'exploration',%s,%s,80,%s,'시드',%s,1,'RUNNING',"
            "now() - interval '1 hour') RETURNING id",
            (run["id"], node, asset_id, f"seed-{node}", Jsonb({}))).fetchone()["id"]
        it = worker.load_item(ctx, dict(self.conn.execute("SELECT * FROM backlog_items WHERE id=%s", (item_id,)).fetchone()))
        worker._explore_step(ctx, it, None, 1, "http.request", {"url": "http://baseline-demo.test/item?id=5", "method": "GET"})
        return ctx, run

    def _probe_items(self, run):
        return self.conn.execute("SELECT * FROM backlog_items WHERE run_id=%s AND idempotency_key LIKE 'probe:%%'",
                                 (run["id"],)).fetchall()

    def test_route_creates_one_task_per_param_and_is_idempotent(self):
        ctx, run = self._ctx(_safe)
        self.assertEqual(routing.route(ctx), 1)
        self.assertEqual(routing.route(ctx), 0)  # 같은 지점은 다시 만들지 않는다
        items = self._probe_items(run)
        self.assertEqual(len(items), 1)
        self.assertEqual(len(items[0]["payload"]["probe"]["calls"]), 1 + len(probes.PAYLOADS))

    def test_probe_runs_without_llm_and_confirms_reflected_xss(self):
        ctx, run = self._ctx(_vulnerable)
        routing.route(ctx)
        self.conn.execute("UPDATE backlog_items SET status='RUNNING', lease_until=now()+interval '1 hour' "
                          "WHERE run_id=%s AND idempotency_key LIKE 'probe:%%'", (run["id"],))
        item = self._probe_items(run)[0]
        status, _ = worker._run_exploration(ctx, worker.load_item(ctx, dict(item)), None)
        self.assertEqual(status, "SUCCEEDED")
        n = self.conn.execute("SELECT count(*) AS n FROM findings WHERE run_id=%s", (run["id"],)).fetchone()["n"]
        self.assertGreaterEqual(n, 1)
        routing.route(ctx)  # 프로브 자신이 만든 fact 에서는 새 작업이 생기지 않는다
        self.assertEqual(len(self._probe_items(run)), 1)

    def test_safe_target_yields_no_finding(self):
        ctx, run = self._ctx(_safe)
        routing.route(ctx)
        item = self._probe_items(run)[0]
        self.conn.execute("UPDATE backlog_items SET status='RUNNING' WHERE id=%s", (item["id"],))
        worker._run_exploration(ctx, worker.load_item(ctx, dict(item)), None)
        n = self.conn.execute("SELECT count(*) AS n FROM findings WHERE run_id=%s", (run["id"],)).fetchone()["n"]
        self.assertEqual(n, 0)


if __name__ == "__main__":
    unittest.main()
