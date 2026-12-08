from webapi.routers.runs import agent_states


def _s(status="RUNNING", bl=None, fd=None, calls=(), ev=None, killed=False, rules=0):
    return agent_states({"status": status}, bl or {}, fd or {}, list(calls), ev, killed, rules)


def test_roles():
    assert _s(bl={"RUNNING": 1})["operator"]["state"] == "TOOL_CALL"
    assert _s(bl={"BLOCKED": 2})["policy"]["state"] == "POLICY_BLOCKED"
    assert _s(fd={"NEEDS_REVIEW": 1})["reviewer"]["state"] == "AWAITING_APPROVAL"
    assert _s(rules=2)["rules"]["state"] == "DONE"
    assert _s()["dispatcher"]["state"] is None  # 미구현 역할
    assert all(a["state"] in ("KILLED", None) for a in _s(killed=True).values())
    recent = [{"purpose": "coverage_review", "ok": True, "age": 5}]
    assert _s(calls=recent)["critic"]["state"] == "DONE"
    assert _s(calls=[{"purpose": "explore", "ok": True, "age": 500}])["strategist"]["state"] == "IDLE"
    assert _s(calls=[{"purpose": "analyze:X-1", "ok": True, "age": 5}])["reporter"]["state"] == "DONE"
