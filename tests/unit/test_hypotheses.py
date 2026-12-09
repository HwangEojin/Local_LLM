"""S2-4: 가설 원장 — 허용된 전이만, SUPPORTED/REFUTED 는 실존 증거 인용 필수, 제안→가설→작업 연동."""
import json
import unittest

from audit.models import ConfigError, ToolOutput, ToolSpec
from psycopg.types.json import Jsonb

from diagnostic_workbench import config, db, explore, hypotheses, planner, runs, worker


class _LLM:
    model = "fake-hyp"

    def __init__(self, proposals):
        self.proposals = proposals

    def structured_chat(self, messages, schema, purpose):
        if purpose == "bootstrap_probe":
            return {"tool": "", "target_id": "", "args": {}, "rationale": ""}
        return {"proposals": self.proposals if purpose == "explore" else []}


class HypothesisTest(unittest.TestCase):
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

    def _setup(self):
        run = runs.create_run(self.conn, self.cfg, ["baseline-demo"], "pytest-hyp", checklist_id=None, use_llm=True)
        self.addCleanup(self.conn.commit)
        ctx = runs.build_context(self.cfg, self.conn, run)
        asset = self.conn.execute("SELECT asset_id FROM run_assets WHERE run_id=%s", (run["id"],)).fetchone()["asset_id"]
        eid = self.conn.execute(
            "INSERT INTO evidence (run_id, asset_id, requirement_id, tool, args, success, rel_path, sha256, size) "
            "VALUES (%s,%s,'TEST-HYP','test.manual','{}',true,'test/fake.txt',repeat('a',64),0) RETURNING id",
            (run["id"], asset)).fetchone()["id"]
        return run, ctx, asset, str(eid)

    def _state(self, h):
        return self.conn.execute("SELECT state FROM exploration_nodes WHERE id=%s", (h,)).fetchone()["state"]

    def test_transitions_and_evidence_rule(self):
        run, ctx, asset, eid = self._setup()
        h = hypotheses.add(self.conn, run["id"], vuln_class="SQLI", statement="id 매개변수 SQLi", asset_id=asset)
        self.assertFalse(hypotheses.transition(self.conn, run["id"], h, "SUPPORTED", [eid]))  # OPEN -> SUPPORTED 불가
        self.assertTrue(hypotheses.transition(self.conn, run["id"], h, "TESTING"))
        self.assertFalse(hypotheses.transition(self.conn, run["id"], h, "SUPPORTED", []))  # 증거 없음
        self.assertFalse(hypotheses.transition(self.conn, run["id"], h, "REFUTED", ["00000000-0000-0000-0000-000000000000"]))
        self.assertEqual(self._state(h), "TESTING")
        self.assertTrue(hypotheses.transition(self.conn, run["id"], h, "SUPPORTED", [eid], "확인"))
        self.assertFalse(hypotheses.transition(self.conn, run["id"], h, "TESTING"))  # 종결 상태는 되돌릴 수 없음
        hist = self.conn.execute("SELECT payload FROM exploration_nodes WHERE id=%s", (h,)).fetchone()["payload"]["history"]
        self.assertEqual([x["to"] for x in hist], ["TESTING", "SUPPORTED"])

    def test_proposal_with_vuln_class_creates_hypothesis_and_task_settles_it(self):
        run, ctx, asset, eid = self._setup()
        ctx.registry["test.probe"] = ToolSpec("test.probe", True, {}, {}, lambda a: ToolOutput(b"{}", "t/1"))
        ctx.llm = _LLM([{"rationale": "XSS 가능성", "expected_evidence": "x", "stop_condition": "x",
                         "target_id": "baseline-demo", "tool": "test.probe", "args": {}, "vuln_class": "XSS",
                         "based_on_evidence_ids": [eid]}])
        self.assertEqual(explore.propose(ctx), 1)
        h = self.conn.execute("SELECT id, state FROM exploration_nodes WHERE run_id=%s AND kind='hypothesis'",
                              (run["id"],)).fetchone()
        self.assertEqual(h["state"], "OPEN")
        intent = self.conn.execute("SELECT dst_id FROM exploration_edges WHERE src_id=%s AND rel='spawns'",
                                   (h["id"],)).fetchone()["dst_id"]
        hypotheses.start_for_task(self.conn, run["id"], intent)
        self.assertEqual(self._state(h["id"]), "TESTING")
        hypotheses.settle_after_task(self.conn, run["id"], intent)  # 연결된 발견 없음
        self.assertEqual(self._state(h["id"]), "INCONCLUSIVE")

    def _task(self, run, asset, h_kwargs, key):
        """가설(h_kwargs) + 그 가설이 만든 PENDING 탐색 작업 하나."""
        intent = self.conn.execute("INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'intent','llm','{}') "
                                   "RETURNING id", (run["id"],)).fetchone()["id"]
        h = hypotheses.add(self.conn, run["id"], vuln_class="OTHER", statement="x", asset_id=asset, intent_id=intent,
                           **h_kwargs)
        item = self.conn.execute(
            "INSERT INTO backlog_items (run_id, kind, exploration_node_id, asset_id, priority, idempotency_key, reason, "
            "payload, max_attempts) VALUES (%s,'exploration',%s,%s,80,%s,'t',%s,1) RETURNING id",
            (run["id"], intent, asset, key, Jsonb({"tool": "test.probe", "args": {}}))).fetchone()["id"]
        return h, item

    def _status(self, item):
        r = self.conn.execute("SELECT status, blocked_reason FROM backlog_items WHERE id=%s", (item,)).fetchone()
        return r["status"], r["blocked_reason"]

    def test_task_waits_for_prerequisite_hypothesis_and_required_fact(self):
        """X9: 선행 가설이 SUPPORTED 가 되고 필요한 관찰이 실제로 있을 때만 작업이 READY 가 된다(Python 판정)."""
        run, ctx, asset, eid = self._setup()
        ctx.registry["test.probe"] = ToolSpec("test.probe", True, {}, {}, lambda a: ToolOutput(b"{}", "t/1"))
        a, _ = self._task(run, asset, {}, "x9-a")
        spec = {"type": "set_cookie", "name": "sid"}
        b, item = self._task(run, asset, {"depends_on": a, "required_facts": [spec]}, "x9-b")
        planner._admit(ctx)
        st, why = self._status(item)
        self.assertEqual(st, "BLOCKED")
        self.assertIn("선행 가설", why)
        hypotheses.transition(self.conn, run["id"], a, "TESTING")
        hypotheses.transition(self.conn, run["id"], a, "SUPPORTED", [eid], "확인")
        planner._admit(ctx)
        self.assertIn("필요한 관찰", self._status(item)[1])  # 가설은 충족, 관찰은 아직
        fact = self.conn.execute(
            "INSERT INTO exploration_nodes (run_id, kind, state, origin, payload) VALUES (%s,'fact','RECORDED','worker',%s) "
            "RETURNING id", (run["id"], Jsonb({"observations": [{"type": "set_cookie", "name": "sid", "flags": []}]}))
        ).fetchone()["id"]
        planner._admit(ctx)
        self.assertEqual(self._status(item)[0], "READY")
        self.assertTrue(hypotheses.fact_matches(self.conn, run["id"], {"type": "set_cookie", "name": "sid"}))
        self.assertFalse(hypotheses.fact_matches(self.conn, run["id"], {"type": "redirect", "offsite": True}))

    def test_unknown_prerequisite_id_rejects_the_proposal(self):
        run, ctx, asset, eid = self._setup()
        ctx.registry["test.probe"] = ToolSpec("test.probe", True, {}, {}, lambda a: ToolOutput(b"{}", "t/1"))
        ctx.llm = _LLM([{"rationale": "r", "expected_evidence": "x", "stop_condition": "x", "target_id": "baseline-demo",
                         "tool": "test.probe", "args": {}, "based_on_evidence_ids": [eid],
                         "depends_on_hypothesis": "00000000-0000-0000-0000-000000000000"}])
        self.assertEqual(explore.propose(ctx), 0)  # 게이트 없이 실행되지 않는다


if __name__ == "__main__":
    unittest.main()
