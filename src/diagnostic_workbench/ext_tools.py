"""외부 진단 도구 연동(UPGRADE_PLAN.md O): sqlmap·nuclei·ffuf·interactsh.

- 바이너리가 있을 때만 등록한다(workbench.json 경로 → PATH → data/tools). 없으면 아무것도 바뀌지 않는다
  (OD2: 설치는 추후 일괄). 경로를 명시했는데 그 파일이 없으면 PATH 로 대신 찾지 않고 등록하지 않는다.
- 인자는 화이트리스트 스키마로만 받고 명령줄은 Python 이 고정 형태의 리스트로 조립한다(셸 없음) — 모델이 임의 플래그를
  넣을 수 없다(sqlmap 의 --os-shell/--file-write/--sql-query 같은 변경·셸 옵션, nuclei 사용자 템플릿 경로 등).
- 실행 승인 없음(OD3: 자동). read_only=False — 대량 요청 도구라 실패해도 자동 재시도하지 않는다.
- 결과는 증거로만(OD4) — 도구가 '취약'이라고 해도 finding 을 자동으로 만들지 않는다.
- 리다이렉트를 따라가지 않게 하고(ffuf -r 없음, nuclei -fr 없음, sqlmap follow=N), OS 프록시 환경 변수를 지운 채
  실행한다(H6). upstream_proxy 가 있으면 각 도구의 프록시 옵션으로만 넘긴다.
- nuclei 의 OOB 검사는 기본으로 공개 interactsh 서버를 부르므로 끈다(-ni). 자체 서버(interactsh_server)가 있으면 그걸 쓴다.
  interactsh 도구는 자체 서버가 설정됐을 때만 등록한다(공개 서버로는 콜백이 제3자를 거친다).
- Kill Switch: 실행 중 STOP 파일이 생기면 프로세스를 죽인다(tools._run_cancelable 재사용).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from audit.models import ToolError, ToolOutput, ToolSpec

_PUBLIC_OAST = ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "interact.sh")
_PROXY_ENV = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
_OOB_PAYLOAD_WAIT_S = 8  # interactsh-client 가 서버에 등록하고 페이로드 주소를 출력할 때까지 기다리는 시간
_URL = {"type": "string", "pattern": "^https?://", "maxLength": 4096}

SQLMAP_ARGS = {
    "type": "object", "additionalProperties": False, "required": ["url"],
    "properties": {
        "url": _URL,
        "data": {"type": "string", "maxLength": 100_000},  # POST 본문
        "cookie": {"type": "string", "maxLength": 8192},
        "param": {"type": "string", "pattern": r"^[A-Za-z0-9_.\-\[\]]{1,100}$"},  # 시험할 매개변수(-p)
        "level": {"type": "integer", "minimum": 1, "maximum": 5},
        # risk 3 은 UPDATE 계열 페이로드가 섞여 데이터를 바꿀 수 있어 막는다
        "risk": {"type": "integer", "minimum": 1, "maximum": 2},
        "technique": {"type": "string", "pattern": "^[BEUSTQ]{1,6}$"},
    },
}
NUCLEI_ARGS = {
    "type": "object", "additionalProperties": False, "required": ["url"],
    "properties": {
        "url": _URL,
        "severity": {"type": "string",
                     "pattern": "^(info|low|medium|high|critical)(,(info|low|medium|high|critical)){0,4}$"},
        "tags": {"type": "string", "pattern": "^[a-z0-9_-]{1,40}(,[a-z0-9_-]{1,40}){0,19}$"},
        "rate": {"type": "integer", "minimum": 1, "maximum": 100},  # 초당 요청 수
    },
}


def _clean_env() -> dict:
    return {k: v for k, v in os.environ.items() if k.lower() not in _PROXY_ENV}


def find_exe(cfg, key: str, names: tuple[str, ...]) -> str | None:
    conf = (cfg.ext_tools or {}).get(key)
    if conf:
        return conf if Path(conf).exists() else None
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    for n in names:
        for cand in (Path(cfg.home) / "data" / "tools" / n, Path(cfg.home) / "data" / "tools" / f"{n}.exe"):
            if cand.exists():
                return str(cand)
    return None


def _cmd(exe: str) -> list[str]:
    return [sys.executable, exe] if exe.lower().endswith(".py") else [exe]  # sqlmap.py 등 파이썬 스크립트는 현재 인터프리터로


def _check(p: subprocess.CompletedProcess, name: str) -> None:
    if p.returncode != 0:
        raise ToolError(f"{name} 종료 코드 {p.returncode}: {p.stderr[-300:].decode(errors='replace').strip()}")


def _limited(data: bytes, version: str, limit: int) -> ToolOutput:
    return ToolOutput(data[:limit], version, truncated=len(data) > limit)


def _run_for(cmd: list[str], seconds: float, stop_file: Path) -> bytes:
    """정해진 시간 동안만 돌리고 끝내 출력(stdout+stderr)을 모은다 — 계속 폴링하는 interactsh-client 용."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         env=_clean_env())
    deadline = time.monotonic() + seconds
    try:
        while time.monotonic() < deadline and p.poll() is None:
            if stop_file.exists():
                p.kill()
                raise ToolError(f"전체 중지 스위치로 실행 중인 프로세스를 종료함 ({stop_file})")
            time.sleep(0.2)
    finally:
        if p.poll() is None:
            p.kill()
    out, _ = p.communicate(timeout=10)
    return out or b""


def make_tools(cfg, run_cancelable) -> dict[str, ToolSpec]:
    tools: dict[str, ToolSpec] = {}
    limit = cfg.settings.limits["max_evidence_bytes"]
    up = cfg.upstream_proxy
    ext = cfg.ext_tools or {}

    def run(cmd, timeout):
        try:
            return run_cancelable(cmd, timeout, cfg.stop_file, env=_clean_env())
        except subprocess.TimeoutExpired:
            raise ToolError(f"{Path(cmd[0]).name} 시간 초과 ({timeout}초)") from None
        except OSError as e:
            raise ToolError(f"{Path(cmd[0]).name} 을(를) 실행할 수 없음: {e}") from None

    sqlmap = find_exe(cfg, "sqlmap_path", ("sqlmap", "sqlmap.py"))
    if sqlmap:
        def sqlmap_scan(args):
            with tempfile.TemporaryDirectory() as out_dir:
                cmd = [*_cmd(sqlmap), "-u", args["url"], "--batch", "--disable-coloring", "--answers=follow=N",
                       "--level", str(args.get("level", 1)), "--risk", str(args.get("risk", 1)),
                       "--output-dir", out_dir,
                       *(["--technique", args["technique"]] if args.get("technique") else []),
                       *(["-p", args["param"]] if args.get("param") else []),
                       *(["--data", args["data"]] if args.get("data") else []),
                       *(["--cookie", args["cookie"]] if args.get("cookie") else []),
                       *(["--proxy", up] if up else ["--ignore-proxy"])]
                p = run(cmd, 900)
            _check(p, "sqlmap")
            return _limited(p.stdout, "sqlmap", limit)

        tools["sqlmap.scan"] = ToolSpec("sqlmap.scan", False, SQLMAP_ARGS, {"url": "url"}, sqlmap_scan, "sqlmap")

    nuclei = find_exe(cfg, "nuclei_path", ("nuclei",))
    if nuclei:
        oast = ext.get("interactsh_server")

        def nuclei_scan(args):
            cmd = [*_cmd(nuclei), "-u", args["url"], "-jsonl", "-silent", "-nc", "-duc", "-timeout", "10",
                   "-rl", str(args.get("rate", 30)),
                   *(["-severity", args["severity"]] if args.get("severity") else []),
                   *(["-tags", args["tags"]] if args.get("tags") else []),
                   *(["-iserver", oast] if oast else ["-ni"]),
                   *(["-proxy", up] if up else [])]
            p = run(cmd, 900)
            _check(p, "nuclei")
            return _limited(p.stdout, "nuclei", limit)

        tools["nuclei.scan"] = ToolSpec("nuclei.scan", False, NUCLEI_ARGS, {"url": "url"}, nuclei_scan, "nuclei")

    ffuf = find_exe(cfg, "ffuf_path", ("ffuf",))
    wl_dir = Path(ext.get("wordlists_dir") or Path(cfg.home) / "data" / "wordlists")
    wordlists = {p.stem: p for p in sorted(wl_dir.glob("*.txt"))} if wl_dir.is_dir() else {}
    if ffuf and wordlists:  # 단어 목록이 하나도 없으면 돌릴 수 없으니 등록하지 않는다
        ffuf_args = {
            "type": "object", "additionalProperties": False, "required": ["url", "wordlist"],
            "properties": {
                "url": {"type": "string", "pattern": "^https?://.*FUZZ", "maxLength": 4096},  # FUZZ 자리에 단어가 들어감
                "wordlist": {"enum": sorted(wordlists)},
                "match_codes": {"type": "string", "pattern": r"^\d{3}(,\d{3}){0,19}$"},
                "extensions": {"type": "string", "pattern": r"^\.[a-z0-9]{1,8}(,\.[a-z0-9]{1,8}){0,9}$"},
                "rate": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        }

        def ffuf_fuzz(args):
            with tempfile.TemporaryDirectory() as tmp:
                out_file = Path(tmp) / "ffuf.json"
                cmd = [*_cmd(ffuf), "-u", args["url"], "-w", str(wordlists[args["wordlist"]]), "-of", "json",
                       "-o", str(out_file), "-s", "-t", "10", "-timeout", "10", "-rate", str(args.get("rate", 50)),
                       "-mc", args.get("match_codes", "200,204,301,302,307,401,403,405"),
                       *(["-e", args["extensions"]] if args.get("extensions") else []),
                       *(["-x", up] if up else [])]
                p = run(cmd, 900)
                _check(p, "ffuf")
                data = out_file.read_bytes() if out_file.exists() else p.stdout
            return _limited(data, "ffuf", limit)

        tools["ffuf.fuzz"] = ToolSpec("ffuf.fuzz", False, ffuf_args, {"url": "url"}, ffuf_fuzz, "ffuf")

    interactsh = find_exe(cfg, "interactsh_path", ("interactsh-client",))
    server = ext.get("interactsh_server")
    server_host = (urlsplit(server).hostname or "").lower() if server else ""
    if interactsh and server_host and not any(server_host == d or server_host.endswith("." + d) for d in _PUBLIC_OAST):
        session = Path(cfg.home) / "data" / "oob" / "interactsh-session.yaml"
        payload_re = re.compile(r"\b[a-z0-9]{20,}\." + re.escape(server_host) + r"\b", re.I)
        base = [*_cmd(interactsh), "-server", server, "-sf", str(session), "-json", "-nc"]

        def oob_new_payload(args):
            session.parent.mkdir(parents=True, exist_ok=True)
            text = _run_for([*base, "-n", "1"], _OOB_PAYLOAD_WAIT_S, cfg.stop_file).decode("utf-8", "replace")
            m = payload_re.search(text)
            if not m:
                raise ToolError("interactsh 페이로드 주소를 출력에서 찾지 못함 — 서버 주소·토큰을 확인하세요")
            return ToolOutput(json.dumps({"payload": m.group(0), "server": server_host}).encode(), "interactsh")

        def oob_poll(args):
            if not session.exists():
                raise ToolError("아직 oob.new_payload 로 만든 세션이 없음")
            out = _run_for([*base, "-n", "1"], args.get("seconds", 10), cfg.stop_file)
            lines = [ln for ln in out.decode("utf-8", "replace").splitlines() if ln.lstrip().startswith("{")]
            return _limited("\n".join(lines).encode(), "interactsh", limit)

        tools["oob.new_payload"] = ToolSpec("oob.new_payload", True, {"type": "object", "additionalProperties": False},
                                            {}, oob_new_payload, "interactsh")
        tools["oob.poll"] = ToolSpec("oob.poll", True, {
            "type": "object", "additionalProperties": False,
            "properties": {"seconds": {"type": "integer", "minimum": 3, "maximum": 60}}}, {}, oob_poll, "interactsh")
    return tools
