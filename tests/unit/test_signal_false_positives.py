"""L: 결정론적 탐지 신호 오탐 수정(UPGRADE_PLAN.md L)을 확인한다.

- L0 에서 재현한 오탐(Burp 요청 쪽 페이로드, JSON 에코, 302 CSRF, 무관한 커널 문자열)이 더 이상 일치하지 않는다.
- XSS 문맥(Content-Type, 주석·원시 텍스트 요소, 빠져나오는 페이로드), 헤더 없는 출력은 HTML 로 간주(LD4).
- SSTI 는 임의의 a*b, 흔한 곱(49)도 일치 유지(LD2)하되 사유에 약하다고 적는다.
- CMDI 는 보낸 명령과 그 출력이 짝이 맞아야 하고, Windows 명령도 인식한다. `&id=5` 같은 평범한 매개변수는 시도가 아니다.
- SQLi: 페이로드 없는 기준 응답(같은 실행의 기존 증거)에도 같은 DB 오류가 있으면 불일치, 불린 차등은 기준 응답 잡음의
  3배를 넘어야 일치(LD3).
"""
import types
import unittest

from psycopg.types.json import Jsonb

from audit import signals
from audit.models import ConfigError, ToolOutput
from diagnostic_workbench import config, db, evidence, worker

XSS = "<script>alert(1)</script>"


def _burp(request_line: str, response: str) -> bytes:
    """실제 Burp MCP 출력 모양 — JSON 문자열 안에 이스케이프된 \\r\\n."""
    esc = lambda s: s.replace("\r\n", "\\\\r\\\\n")  # noqa: E731
    return ('{"content": [{"text": "HttpRequestResponse{httpRequest=' + esc(request_line) + ', httpResponse='
            + esc(response) + '}"}]}').encode()


class XssTest(unittest.TestCase):
    def test_burp_request_side_payload_is_not_reflection(self):
        body = _burp(f"GET /s?q={XSS} HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\n\r\n<html>no reflection</html>")
        self.assertFalse(signals.verify_xss({"content": f"GET /s?q={XSS}"}, body).matched)

    def test_burp_response_reflection_still_matches(self):
        body = _burp(f"GET /s?q={XSS} HTTP/1.1\r\n", f"HTTP/1.1 200 OK\r\n\r\n<html>you said {XSS}</html>")
        self.assertTrue(signals.verify_xss({"content": f"GET /s?q={XSS}"}, body).matched)

    def test_json_response_is_not_xss(self):
        body = f'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{"q":"{XSS}"}}'.encode()
        self.assertFalse(signals.verify_xss({"q": XSS}, body).matched)

    def test_html_response_matches(self):
        body = f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>{XSS}</p>".encode()
        self.assertTrue(signals.verify_xss({"q": XSS}, body).matched)

    def test_headerless_output_is_treated_as_html(self):  # LD4
        self.assertTrue(signals.verify_xss({"q": XSS}, f"<p>{XSS}</p>".encode()).matched)

    def test_inert_contexts_do_not_match(self):
        for page in (f"<!-- {XSS} -->", f"<textarea>{XSS}</textarea>", f"<title>{XSS}</title>"):
            with self.subTest(page=page):
                self.assertFalse(signals.verify_xss({"q": XSS}, page.encode()).matched)

    def test_payload_breaking_out_of_textarea_matches(self):
        probe = f"</textarea>{XSS}"
        self.assertTrue(signals.verify_xss({"q": probe}, f"<textarea>{probe}</textarea>".encode()).matched)


class CsrfTest(unittest.TestCase):
    def test_redirect_to_login_is_not_success(self):
        self.assertFalse(signals.verify_csrf({}, b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n").matched)

    def test_burp_request_line_does_not_supply_status(self):
        body = _burp("POST /email HTTP/1.1\r\n", "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n")
        self.assertFalse(signals.verify_csrf({}, body).matched)


class SstiTest(unittest.TestCase):
    def test_large_product_matches(self):
        r = signals.verify_ssti({"name": "{{1337*7331}}"}, b"hello 9801547")
        self.assertTrue(r.matched)
        self.assertNotIn("흔한 수", r.reason)

    def test_small_product_still_matches_but_says_weak(self):  # LD2
        r = signals.verify_ssti({"name": "{{7*7}}"}, b"Showing 49 results")
        self.assertTrue(r.matched)
        self.assertIn("흔한 수", r.reason)

    def test_echoed_expression_and_partial_digits_do_not_match(self):
        self.assertFalse(signals.verify_ssti({"n": "${1337*7331}"}, b"hello ${1337*7331}").matched)
        self.assertFalse(signals.verify_ssti({"n": "{{7*7}}"}, b"order 1490").matched)  # 49 가 다른 수의 일부

    def test_classifier_accepts_any_product(self):
        self.assertEqual(signals.classify_payload({"q": "{{1337*7331}}"}), "SSTI")


class CmdiTest(unittest.TestCase):
    def test_unrelated_kernel_string_does_not_match_id(self):
        self.assertFalse(signals.verify_cmdi({"q": ";id"}, b"<p>Tested on Linux server 5.15.0 LTS</p>").matched)

    def test_command_output_pairs(self):
        cases = [(";id", b"uid=33(www-data) gid=33(www-data)"),
                 (";cat /etc/passwd", b"root:x:0:0:root:/root:/bin/bash"),
                 ("|uname -a", b"Linux web01 5.15.0-91-generic #101 SMP"),
                 ("& whoami", b"nt authority\\system"),
                 ("& type c:\\windows\\win.ini", b"; for 16-bit app support\r\n[fonts]\r\n"),
                 ("& ver", b"Microsoft Windows [Version 10.0.19045.3803]")]
        for payload, out in cases:
            with self.subTest(payload=payload):
                self.assertEqual(signals.classify_payload({"q": payload}), "CMDI")
                self.assertTrue(signals.verify_cmdi({"q": payload}, out).matched)

    def test_plain_query_parameter_is_not_a_cmdi_attempt(self):
        self.assertIsNone(signals.classify_payload({"url": "http://t/page?a=1&id=5"}))


class XxeSsrfWindowsTest(unittest.TestCase):
    def test_win_ini_content(self):
        body = b"<r>; for 16-bit app support\r\n[fonts]\r\n</r>"
        self.assertTrue(signals.verify_xxe({}, body).matched)
        self.assertTrue(signals.verify_ssrf({}, body).matched)


class BooleanNoiseTest(unittest.TestCase):
    def test_noise_floor_raises_threshold(self):
        true, false = b"x" * 1000, b"x" * 960
        self.assertTrue(signals.verify_sqli_boolean_diff(true, false).matched)
        self.assertFalse(signals.verify_sqli_boolean_diff(true, false, noise=30).matched)


class SqliBaselineDB(unittest.TestCase):
    """LD3: 기준 응답은 같은 실행의 기존 증거로만. 끝에서 rollback — 실제 DB 에 남기지 않는다."""

    @classmethod
    def setUpClass(cls):
        try:
            cls.cfg = config.load(None)
            cls.conn = db.connect(cls.cfg.dsn)
            db.require_migrated(cls.conn, cls.cfg.migrations_dir)
        except ConfigError as e:
            raise unittest.SkipTest(f"DB 연결/마이그레이션 불가: {e}") from None

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "conn"):
            cls.conn.rollback()
            cls.conn.close()

    def setUp(self):
        self.run_id = self.conn.execute(
            "INSERT INTO runs (engagement_id, operator, scope, budget) VALUES ('TEST-L', 'pytest', %s, %s) "
            "RETURNING id", (Jsonb({}), Jsonb({}))).fetchone()["id"]
        self.asset = self.conn.execute(
            "INSERT INTO assets (kind, value, source) VALUES ('host', 'l-baseline-test.invalid', 'operator') "
            "ON CONFLICT (company, kind, value) DO UPDATE SET value = EXCLUDED.value RETURNING id").fetchone()["id"]
        self.ctx = types.SimpleNamespace(conn=self.conn, run={"id": self.run_id}, cfg=self.cfg)

    def _store(self, args, body: bytes):
        return evidence.store(self.conn, self.cfg.evidence_dir, run_id=self.run_id, asset_id=self.asset,
                              requirement_id="l-test", tool="http.request", args=args,
                              output=ToolOutput(body, "test/1"))

    def _finding_for(self, args, body):
        fact = self.conn.execute(
            "INSERT INTO exploration_nodes (run_id, kind, origin, payload) VALUES (%s,'fact','worker','{}') "
            "RETURNING id", (self.run_id,)).fetchone()["id"]
        eid = self._store(args, body)
        worker._promote_exploration_finding(self.ctx, {"asset_id": self.asset}, fact, eid, args, body)
        return self.conn.execute("SELECT count(*) AS n FROM exploration_edges WHERE src_id=%s AND rel='proves'",
                                 (fact,)).fetchone()["n"]

    def test_error_also_in_clean_baseline_is_not_sqli(self):
        page = b"HTTP/1.1 200 OK\r\n\r\n<pre>Warning: mysqli_connect(): debug banner</pre>"
        self._store({"url": "http://l-baseline-test.invalid/item?id=1", "method": "GET"}, page)  # 페이로드 없음
        attack = {"url": "http://l-baseline-test.invalid/item?id=1'--", "method": "GET"}
        self.assertEqual(self._finding_for(attack, page), 0)

    def test_error_without_baseline_still_matches(self):
        attack = {"url": "http://l-baseline-test.invalid/other?id=1'--", "method": "GET"}
        body = b"HTTP/1.1 500 Error\r\n\r\nYou have an error in your SQL syntax; check the manual for MySQL"
        self.assertEqual(self._finding_for(attack, body), 1)

    def test_baseline_noise_is_measured_from_clean_responses(self):
        url = "http://l-baseline-test.invalid/list"
        for n in (1000, 1060):  # 페이로드 없는 같은 지점 응답끼리 60자 차이 → 잡음 기준 180자
            self._store({"url": url, "method": "GET"}, b"HTTP/1.1 200 OK\r\n\r\n" + b"a" * n)
        args = {"url": url + "?q=1", "method": "GET"}
        self.assertEqual(worker._baseline_noise(worker._clean_baselines(self.ctx, self.asset, args, [])), 60)


if __name__ == "__main__":
    unittest.main()
