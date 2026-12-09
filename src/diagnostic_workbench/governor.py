"""X3: 호스트 단위 대상 보호 거버너 — 정책 ALLOW 직후·송신 직전에 `worker.run_tool` 이 거친다.

세 가지를 한다(모두 호스트별): ① 호출 간 최소 간격(`min_call_interval_ms`) ② 동시 송신 수 상한 ③ 서킷 브레이커 —
연속 실패가 `BREAKER_FAILS` 회면 `BREAKER_COOLDOWN_S` 동안 그 호스트로 보내지 않는다(대상이 막거나 죽었는데 병렬로
두드리지 않기). 상태가 불명확하거나 거버너가 오류면 **보내지 않는다**(§8-4): `slot()` 안에서 예외가 나면 송신 전이다.

상태는 프로세스 메모리다 — 판정이 아니라 속도·보호 장치이고, 재시작하면 초기화되는 것이 안전한 쪽이다
(CLAUDE.md §4 "메모리 상태 판정 금지"는 finding·승인·정책 판정에 대한 것). 여러 worker 스레드가 같은 인스턴스를 쓴다.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

from audit.models import ToolError

MAX_INFLIGHT = 2          # 호스트당 동시 송신
BREAKER_FAILS = 5         # 연속 실패(차단·오류) 횟수
BREAKER_COOLDOWN_S = 60   # 열린 뒤 다시 시도하기까지


class GovernorDenied(ToolError):
    """거버너가 송신하지 않았다(브레이커 열림). 대상의 실패가 아니므로 실패 횟수에 넣지 않는다."""


class _Host:
    def __init__(self):
        self.lock = threading.Lock()
        self.sem = threading.Semaphore(MAX_INFLIGHT)
        self.last = 0.0
        self.fails = 0
        self.open_until = 0.0


_HOSTS: dict[str, _Host] = {}
_REG_LOCK = threading.Lock()


def host_key(spec, args: dict) -> str:
    """도구 인자에서 대상 호스트를 뽑는다(scope 인자 기준). 없으면 'local'(셸·로컬 도구)."""
    for name in getattr(spec, "scope_args", {}) or {}:
        v = args.get(name)
        if isinstance(v, str) and v:
            return (urlsplit(v).netloc if "://" in v else v).lower()
    return "local"


def _host(key: str) -> _Host:
    with _REG_LOCK:
        return _HOSTS.setdefault(key, _Host())


@contextmanager
def slot(key: str, interval_ms: int = 0):
    """송신 한 번 분량의 자리. 브레이커가 열려 있으면 GovernorDenied. 안에서 일어난 일은 report() 로 알린다."""
    h = _host(key)
    with h.lock:
        if time.monotonic() < h.open_until:
            raise GovernorDenied(f"호스트 '{key}' 서킷 브레이커가 열려 있어 보내지 않음(연속 실패 {h.fails}회, "
                                 f"{int(h.open_until - time.monotonic())}초 후 재시도)")
    h.sem.acquire()
    try:
        with h.lock:  # 간격은 락 안에서 예약 — 동시에 온 호출이 같은 시각을 잡지 않게
            wait = h.last + interval_ms / 1000 - time.monotonic()
            h.last = max(time.monotonic(), h.last + interval_ms / 1000) if wait > 0 else time.monotonic()
        if wait > 0:
            time.sleep(wait)
        yield
    finally:
        h.sem.release()


def report(key: str, ok: bool) -> None:
    if key == "local":  # 대상이 없는 로컬 도구의 실패는 대상 보호와 무관
        return
    h = _host(key)
    with h.lock:
        if ok:
            h.fails, h.open_until = 0, 0.0
        else:
            h.fails += 1
            if h.fails >= BREAKER_FAILS:
                h.open_until = time.monotonic() + BREAKER_COOLDOWN_S


def reset() -> None:  # 테스트용
    with _REG_LOCK:
        _HOSTS.clear()
