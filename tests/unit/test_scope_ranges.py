"""N: CIDR·와일드카드 범위 대상(UPGRADE_PLAN.md N)을 확인한다.

- 설정 검증: cidr 값은 IP 대역이어야, 와일드카드는 host 대상의 '*.도메인.최상위' 형태만.
- 판정(audit.policy.host_matches 하나): 서브도메인은 어느 깊이든 범위, 도메인 자체(apex)는 아님(ND2).
  cidr 대상은 대역 안의 IP 리터럴만, 호스트 이름은 거부(ND4). '*' 자체를 인자로 쓰면 거부.
- 같은 판정을 쓰는 곳: check_host/check_url, Burp 결과 필터, 기록 프록시, LLM 도구 메뉴 유형 판정.
- 제외 목록이 있을 때 범위 표현 대상 값 자체를 이름 해석하지 않는다(예전엔 모든 호출이 '해석 불가'로 막혔을 것).
"""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from audit.adapters import burp
from audit.models import ConfigError, PolicyDenied, Target, ToolOutput, ToolSpec
from audit.policy import Policy, host_matches
from diagnostic_workbench import policy as wb_policy, prompts, proxy

WILD = Target("w", "host", "*.example.test")
NET = Target("n", "cidr", "10.0.0.0/24")


def _policy(targets):
    tmp = tempfile.mkdtemp()
    return Policy({"engagement_id": "TEST-N", "approved_by": "pytest", "valid_until": "2099-12-31",
                   "targets": targets}, Path(tmp))


class ConfigValidationTest(unittest.TestCase):
    def test_valid_forms_load_and_cidr_is_normalized(self):
        p = _policy([{"target_id": "w", "type": "host", "value": "*.example.test"},
                     {"target_id": "n", "type": "cidr", "value": "10.0.0.7/24"}])
        self.assertEqual(p.target("n").value, "10.0.0.0/24")

    def test_invalid_forms_are_rejected(self):
        for t in ({"target_id": "a", "type": "cidr", "value": "not-a-network"},
                  {"target_id": "b", "type": "host", "value": "*.com"},
                  {"target_id": "c", "type": "host", "value": "a*.example.test"},
                  {"target_id": "d", "type": "url", "value": "https://*.example.test/"}):
            with self.subTest(t=t), self.assertRaises(ConfigError):
                _policy([t])


class HostMatchesTest(unittest.TestCase):
    def test_wildcard(self):
        self.assertTrue(host_matches("app.example.test", WILD))
        self.assertTrue(host_matches("a.b.example.test", WILD))
        self.assertTrue(host_matches("App.Example.Test:8443", WILD))
        self.assertFalse(host_matches("example.test", WILD))  # ND2: apex 아님
        self.assertFalse(host_matches("evil-example.test", WILD))
        self.assertFalse(host_matches("example.test.evil.com", WILD))
        self.assertFalse(host_matches("*.example.test", WILD))  # 와일드카드 자체를 인자로 쓸 수 없음

    def test_cidr(self):
        self.assertTrue(host_matches("10.0.0.5", NET))
        self.assertTrue(host_matches("10.0.0.5:8080", NET))
        self.assertFalse(host_matches("10.0.1.5", NET))
        self.assertFalse(host_matches("intranet.local", NET))  # ND4: 호스트 이름 불가
        v6 = Target("v6", "cidr", "fd00::/64")
        self.assertTrue(host_matches("[fd00::1]:443", v6))
        self.assertFalse(host_matches("fd01::1", v6))

    def test_existing_exact_forms_unchanged(self):
        self.assertTrue(host_matches("localhost", Target("h", "host", "localhost")))
        self.assertFalse(host_matches("sub.localhost", Target("h", "host", "localhost")))
        self.assertTrue(host_matches("x.test", Target("u", "url", "https://x.test/app")))
        self.assertFalse(host_matches("x.test", Target("p", "path", "C:/x")))


class PolicyChecksTest(unittest.TestCase):
    def test_check_host_and_url(self):
        p = Policy.__new__(Policy)
        p.check_host("app.example.test", WILD)
        p.check_url("https://app.example.test:8443/login", WILD)
        p.check_url("http://10.0.0.9/", NET)
        for call in (lambda: p.check_host("example.test", WILD), lambda: p.check_url("https://example.test/", WILD),
                     lambda: p.check_url("http://10.0.9.9/", NET), lambda: p.check_url("http://intra.local/", NET)):
            with self.assertRaises(PolicyDenied):
                call()

    def test_decide_does_not_resolve_range_target_value_when_exclude_is_set(self):
        spec = ToolSpec("t.host", True, {"type": "object"}, {"host": "host"}, lambda a: None)
        ctx = SimpleNamespace(
            cfg=SimpleNamespace(stop_file=Path(tempfile.mkdtemp()) / "STOP", exclude=["10.0.0.99"], intercept_rules=[]),
            targets={"a": NET}, run={"allowed_tools": None, "id": None}, registry={"t.host": spec},
            policy=Policy.__new__(Policy))
        ok = wb_policy.decide(ctx, "t.host", {"host": "10.0.0.5"}, "a")
        self.assertEqual(ok.decision, wb_policy.ALLOW, ok.reason)  # 예전엔 '10.0.0.0/24' 해석 실패로 막혔을 것
        blocked = wb_policy.decide(ctx, "t.host", {"host": "10.0.0.99"}, "a")
        self.assertEqual(blocked.decision, wb_policy.DENY)  # 제외 목록은 그대로 적용


class SharedMatcherUsersTest(unittest.TestCase):
    def test_burp_filter_keeps_only_in_range_hosts(self):
        items = [{"request": "GET / HTTP/1.1\r\nHost: app.example.test\r\n"},
                 {"request": "GET / HTTP/1.1\r\nHost: example.test\r\n"}]
        out = burp.scope_filter(ToolOutput(json.dumps({"content": [{"type": "text", "text": json.dumps(items)}]})
                                           .encode(), "t"), WILD)
        self.assertEqual(json.loads(out.data)["scope_filter"]["kept"], 1)

    def test_proxy_maps_hosts_to_range_targets(self):
        ctx = SimpleNamespace(targets={"w": WILD, "n": NET})
        self.assertEqual(proxy._asset_id_for_host(ctx, "api.example.test"), "w")
        self.assertEqual(proxy._asset_id_for_host(ctx, "10.0.0.3"), "n")
        self.assertFalse(proxy._in_scope(ctx, "example.test"))

    def test_tool_menu_fit_includes_cidr(self):
        self.assertTrue(prompts.scope_kinds_fit(["url"], {"cidr"}))
        self.assertFalse(prompts.scope_kinds_fit(["path"], {"cidr"}))


if __name__ == "__main__":
    unittest.main()
