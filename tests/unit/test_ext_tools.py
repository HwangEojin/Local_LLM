"""O: 외부 진단 도구 래퍼(sqlmap·nuclei·ffuf·interactsh, UPGRADE_PLAN.md O)를 가짜 실행 파일로 확인한다.

실제 바이너리는 아직 설치하지 않았다(OD2) — 그래서 여기서는 '우리가 조립하는 명령줄과 실행 조건'만 확인한다:
등록 조건(경로 없으면 미등록, ffuf 는 단어 목록 필요, interactsh 는 자체 서버만), 고정 플래그(리다이렉트 안 따라감,
프록시 환경 변수 제거·upstream_proxy 만 사용, nuclei 의 공개 OOB 끄기), 스키마로 막는 위험 옵션(sqlmap risk 3),
비정상 종료·Kill Switch 처리. 실제 도구의 출력 형식·동작은 **미확인**.
"""
import json
import os
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from audit import schemas
from audit.models import ToolError
from diagnostic_workbench import ext_tools
from diagnostic_workbench.tools import _run_cancelable

_FAKE = textwrap.dedent('''
    import json, os, sys, time, pathlib
    argv = sys.argv[1:]
    log = os.environ.get("FAKE_TOOL_LOG")
    if log:
        pathlib.Path(log).write_text(json.dumps({"argv": argv, "proxy_env": sorted(
            k for k in os.environ if "proxy" in k.lower())}))
    mode = os.environ.get("FAKE_TOOL_MODE", "")
    if mode == "sleep":
        time.sleep(30)
    if mode == "fail":
        sys.stderr.write("boom")
        sys.exit(3)
    if "-o" in argv:
        pathlib.Path(argv[argv.index("-o") + 1]).write_text('{"results": [{"url": "http://t/admin"}]}')
    if mode == "oob":
        print("[INF] Listing 1 payload: abcdefghijklmnopqrstuvwxyz0123.oob.example.test", flush=True)
        time.sleep(30)
    print("fake-output")
''')


class ExtToolsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.fake = self.home / "fake_tool.py"
        self.fake.write_text(_FAKE, encoding="utf-8")
        self.log = self.home / "argv.json"
        env = mock.patch.dict(os.environ, {"FAKE_TOOL_LOG": str(self.log), "HTTP_PROXY": "http://corp-proxy:3128",
                                           "https_proxy": "http://corp-proxy:3128"})
        env.start()
        self.addCleanup(env.stop)

    def _tools(self, upstream=None, **ext):
        cfg = SimpleNamespace(home=self.home, stop_file=self.home / "STOP", upstream_proxy=upstream,
                              settings=SimpleNamespace(limits={"max_evidence_bytes": 100_000}), ext_tools=ext)
        return ext_tools.make_tools(cfg, _run_cancelable)

    def _argv(self):
        return json.loads(self.log.read_text())

    def test_nothing_registered_when_configured_paths_are_missing(self):
        missing = str(self.home / "nope.exe")
        tools = self._tools(sqlmap_path=missing, nuclei_path=missing, ffuf_path=missing, interactsh_path=missing,
                            interactsh_server="https://oob.example.test")
        self.assertEqual(tools, {})

    def test_sqlmap_fixed_flags_and_no_env_proxy(self):
        spec = self._tools(sqlmap_path=str(self.fake))["sqlmap.scan"]
        self.assertFalse(spec.read_only)
        out = spec.executor({"url": "http://t/item?id=1", "param": "id", "risk": 2, "technique": "BT"})
        self.assertIn(b"fake-output", out.data)
        log = self._argv()
        argv = log["argv"]
        for flag in ("--batch", "--answers=follow=N", "--ignore-proxy", "--output-dir"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--risk") + 1], "2")
        self.assertEqual(argv[argv.index("-p") + 1], "id")
        self.assertEqual(log["proxy_env"], [])  # OS 프록시 환경 변수는 지운 채 실행(H6)
        self.assertNotIn("--os-shell", argv)

    def test_sqlmap_schema_blocks_risk_3_and_unknown_options(self):
        self.assertTrue(schemas.validate({"url": "http://t/", "risk": 3}, ext_tools.SQLMAP_ARGS))
        self.assertTrue(schemas.validate({"url": "http://t/", "os_shell": True}, ext_tools.SQLMAP_ARGS))
        self.assertTrue(schemas.validate({"url": "http://t/", "param": "id --os-shell"}, ext_tools.SQLMAP_ARGS))

    def test_upstream_proxy_is_passed_only_as_flag(self):
        self._tools(upstream="http://10.0.0.1:3128", sqlmap_path=str(self.fake))["sqlmap.scan"].executor(
            {"url": "http://t/"})
        argv = self._argv()["argv"]
        self.assertEqual(argv[argv.index("--proxy") + 1], "http://10.0.0.1:3128")
        self.assertNotIn("--ignore-proxy", argv)

    def test_nuclei_disables_public_oob_unless_self_hosted(self):
        self._tools(nuclei_path=str(self.fake))["nuclei.scan"].executor({"url": "http://t/", "severity": "high"})
        argv = self._argv()["argv"]
        self.assertIn("-ni", argv)
        self.assertNotIn("-fr", argv)  # 리다이렉트 안 따라감
        self._tools(nuclei_path=str(self.fake), interactsh_server="https://oob.example.test")["nuclei.scan"].executor(
            {"url": "http://t/"})
        argv = self._argv()["argv"]
        self.assertEqual(argv[argv.index("-iserver") + 1], "https://oob.example.test")
        self.assertNotIn("-ni", argv)

    def test_ffuf_needs_wordlist_and_reads_json_output(self):
        self.assertNotIn("ffuf.fuzz", self._tools(ffuf_path=str(self.fake)))
        (self.home / "data" / "wordlists").mkdir(parents=True)
        (self.home / "data" / "wordlists" / "common.txt").write_text("admin\nlogin\n")
        spec = self._tools(ffuf_path=str(self.fake))["ffuf.fuzz"]
        self.assertEqual(spec.args_schema["properties"]["wordlist"], {"enum": ["common"]})
        self.assertTrue(schemas.validate({"url": "http://t/admin", "wordlist": "common"}, spec.args_schema))  # FUZZ 필수
        out = spec.executor({"url": "http://t/FUZZ", "wordlist": "common"})
        self.assertIn(b'"results"', out.data)
        self.assertNotIn("-r", self._argv()["argv"])  # 리다이렉트 안 따라감

    def test_interactsh_only_with_self_hosted_server(self):
        self.assertNotIn("oob.new_payload", self._tools(interactsh_path=str(self.fake),
                                                        interactsh_server="https://abc.oast.fun"))
        self.assertNotIn("oob.new_payload", self._tools(interactsh_path=str(self.fake)))
        tools = self._tools(interactsh_path=str(self.fake), interactsh_server="https://oob.example.test")
        with mock.patch.dict(os.environ, {"FAKE_TOOL_MODE": "oob"}), \
                mock.patch.object(ext_tools, "_OOB_PAYLOAD_WAIT_S", 3):  # 가짜 도구가 출력할 실제 시간을 준다
            out = tools["oob.new_payload"].executor({})
        self.assertEqual(json.loads(out.data)["payload"], "abcdefghijklmnopqrstuvwxyz0123.oob.example.test")

    def test_nonzero_exit_is_tool_error(self):
        spec = self._tools(nuclei_path=str(self.fake))["nuclei.scan"]
        with mock.patch.dict(os.environ, {"FAKE_TOOL_MODE": "fail"}), self.assertRaises(ToolError):
            spec.executor({"url": "http://t/"})

    def test_kill_switch_stops_running_tool(self):
        spec = self._tools(nuclei_path=str(self.fake))["nuclei.scan"]
        (self.home / "STOP").write_text("stop")
        with mock.patch.dict(os.environ, {"FAKE_TOOL_MODE": "sleep"}), self.assertRaises(ToolError) as cm:
            spec.executor({"url": "http://t/"})
        self.assertIn("중지 스위치", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
