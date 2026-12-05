"""S2-1: worker 단계 응답의 선택 항목 finding — 인용 증거가 이 작업 STEP_LOG 의 evidence_id 일 때만 기록한다."""
import unittest
import uuid

from tests.unit.test_task_steps import TaskStepsTest, _SeqLLM, worker


def _finding(ids):
    return {"title": "테스트 발견", "vuln_class": "OTHER", "rationale": "응답에 직접 드러남", "remediation": "수정",
            "evidence_ids": ids}


class WorkerFindingTest(TaskStepsTest):
    def _findings(self, run):
        return self.conn.execute("SELECT verification, status, reviewed_by FROM findings WHERE run_id=%s",
                                 (run["id"],)).fetchall()

    def _run_with(self, finding_for):
        llm = _SeqLLM([{"tool": "test.read", "args": {"q": "a"}, "rationale": "2단계"}])
        ctx, it, run = self._setup(llm)
        first = {}
        orig = llm.structured_chat

        def chat(messages, schema, purpose):
            out = orig(messages, schema, purpose)
            if purpose == "worker_step" and llm.step_calls == 1:  # 2단계 선택 시점: 1단계 증거가 STEP_LOG 에 있다
                out["finding"] = finding_for(ctx, it)
            return out
        llm.structured_chat = chat
        worker._run_exploration(ctx, it, None)
        return run

    def test_cited_step_evidence_is_recorded_as_proposed(self):
        def pick(ctx, it):
            eid = self.conn.execute("SELECT id FROM evidence WHERE run_id=%s ORDER BY collected_at LIMIT 1",
                                    (ctx.run["id"],)).fetchone()["id"]
            return _finding([str(eid)])
        run = self._run_with(pick)
        rows = self._findings(run)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["verification"], rows[0]["status"]), ("LLM_PROPOSED", "NEEDS_REVIEW"))
        self.assertTrue(rows[0]["reviewed_by"].startswith("llm:fake-steps"))

    def test_unknown_evidence_id_is_rejected_and_audited(self):
        run = self._run_with(lambda ctx, it: _finding([str(uuid.uuid4())]))
        self.assertEqual(self._findings(run), [])
        n = self.conn.execute("SELECT count(*) AS n FROM audit_events WHERE run_id=%s AND event='llm_finding_rejected'",
                              (run["id"],)).fetchone()["n"]
        self.assertEqual(n, 1)


for _n in [n for n in dir(TaskStepsTest) if n.startswith("test_") and n not in WorkerFindingTest.__dict__]:
    setattr(WorkerFindingTest, _n, None)  # 상속한 J 테스트가 여기서 다시 돌지 않게 한다(fixture 만 재사용)
del TaskStepsTest  # pytest 가 원본을 이 모듈에서 또 수집하지 않게

if __name__ == "__main__":
    unittest.main()
