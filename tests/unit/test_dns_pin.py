"""W8: 제외 목록이 있을 때 http.request 는 검사한 주소로만 연결한다(DNS 재해석으로 제외 주소에 붙지 못함)."""
import http.server
import socket
import threading
import unittest
import urllib.request
from types import SimpleNamespace
from unittest import mock

from audit.models import ToolError
from diagnostic_workbench import http_tool


class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"host={self.headers['Host']}".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _gai(mapping):
    return lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (mapping[host], port))]


class DnsPinTest(unittest.TestCase):
    def test_pinned_connection_uses_checked_address_and_keeps_host_header(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        req = urllib.request.Request(f"http://pinned.test:{port}/")
        # 이름은 해석되지 않는 호스트 — 핀이 없으면 연결 자체가 실패한다
        status, _, _, data = http_tool._send(req, None, None, 1000, pin_ip="127.0.0.1")
        self.assertEqual((status, data), (200, f"host=pinned.test:{port}".encode()))

    def test_excluded_resolution_is_refused(self):
        cfg = SimpleNamespace(exclude=["10.9.9.9"], upstream_proxy=None)
        with mock.patch("socket.getaddrinfo", _gai({"evil.test": "10.9.9.9"})):
            with self.assertRaises(ToolError):
                http_tool._pin_target(cfg, "http://evil.test/")

    def test_returns_checked_address_and_skips_when_no_exclude_or_proxy(self):
        cfg = SimpleNamespace(exclude=["10.9.9.9"], upstream_proxy=None)
        with mock.patch("socket.getaddrinfo", _gai({"ok.test": "10.1.1.1"})):
            self.assertEqual(http_tool._pin_target(cfg, "http://ok.test/"), "10.1.1.1")
        self.assertIsNone(http_tool._pin_target(SimpleNamespace(exclude=[], upstream_proxy=None), "http://ok.test/"))
        self.assertIsNone(http_tool._pin_target(SimpleNamespace(exclude=["x"], upstream_proxy="http://p:1"), "http://ok.test/"))

    def test_unresolvable_name_is_refused(self):
        cfg = SimpleNamespace(exclude=["10.9.9.9"], upstream_proxy=None)
        with mock.patch("socket.getaddrinfo", side_effect=OSError("nxdomain")):
            with self.assertRaises(ToolError):
                http_tool._pin_target(cfg, "http://nx.test/")


if __name__ == "__main__":
    unittest.main()
