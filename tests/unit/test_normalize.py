"""X14·W2: HTTP 발췌 예산 분리와 타입 있는 관찰 추출."""
import unittest

from diagnostic_workbench import normalize

RAW = (b"HTTP/1.1 302 Found\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/7.4.3\r\nLocation: https://evil.test/x\r\n"
       b"Set-Cookie: sid=SECRETVALUE; Path=/; HttpOnly; SameSite=Lax\r\nSet-Cookie: pref=1; Secure\r\n"
       b"Content-Type: text/html\r\nX-Filler: " + b"a" * 800 + b"\r\n\r\n<html>hello search=needle1234 </html>")
ARGS = {"url": "http://t.test/item?id=42&q=needle1234&page=x", "method": "GET"}


class NormalizeTest(unittest.TestCase):
    def test_excerpt_shows_body_despite_long_headers(self):
        text, _ = normalize.excerpt("http.request", RAW)
        self.assertIn("hello", text)  # W2: 예전엔 헤더가 600바이트를 다 먹었다
        self.assertIn("Location: https://evil.test/x", text)
        self.assertNotIn("SECRETVALUE", text)
        self.assertLessEqual(len(text), normalize.EXCERPT_BYTES + 5)

    def test_other_tools_unchanged(self):
        text, trunc = normalize.excerpt("net.x", b"x" * 1000)
        self.assertEqual((len(text), trunc), (600, True))

    def test_observations(self):
        by = {}
        for o in normalize.observations("http.request", ARGS, RAW):
            by.setdefault(o["type"], []).append(o)
        self.assertEqual(by["endpoint"][0]["id_params"], ["id"])
        self.assertEqual(by["endpoint"][0]["param_names"], ["id", "page", "q"])
        self.assertEqual(by["status_class"][0]["class"], "3xx")
        self.assertTrue(by["redirect"][0]["offsite"])
        self.assertEqual({c["name"]: c["flags"] for c in by["set_cookie"]},
                         {"sid": ["httponly", "samesite=lax"], "pref": ["secure"]})
        self.assertEqual({(t["name"], t["version"]) for t in by["tech"]}, {("nginx", "1.18.0"), ("PHP", "7.4.3")})
        self.assertEqual(by["reflected_param"], [{"type": "reflected_param", "param": "q"}])
        self.assertNotIn("SECRETVALUE", str(by))

    def test_non_http_or_garbage_yields_nothing(self):
        self.assertEqual(normalize.observations("net.x", {}, RAW), [])
        self.assertEqual(normalize.observations("http.request", ARGS, b"not http"), [])


if __name__ == "__main__":
    unittest.main()
