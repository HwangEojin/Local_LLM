"""X1: 결정론 프로브 — 페이로드 세트를 코드가 만든다(LLM 이 단계마다 고르지 않음).

프로브는 새 도구가 아니라 **`http.request` 호출 목록**이다. 실행은 worker 가 호출 하나하나를 `run_tool()`
(→ `policy.decide`·증거 저장·`signals` 사후 판정)로 보내므로 송신마다 정책·증거·출처 체인이 그대로 남는다
(CLAUDE.md §4 단일 경로). 판정은 `audit.signals` 가 한다 — 여기서는 판정 가능한 클래스(SQLI·XSS·SSTI)의
페이로드만 만든다. 지금은 GET 쿼리 매개변수만(POST 본문·JSON 은 후속).
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

PARAMS_MAX = 3  # 엔드포인트당 프로브하는 매개변수 수(식별자 후보 먼저)

# (클래스, 원래 값 뒤에 붙일 페이로드, 역할). SQLI 참/거짓 짝은 signals 의 불린 차분(pairing_key)이 판정한다.
PAYLOADS = (
    ("SQLI", "' AND '1'='1", "boolean-true"),
    ("SQLI", "' AND '1'='2", "boolean-false"),
    ("SQLI", "'--", "error"),
    ("XSS", '"><script>alert(1)</script>', "reflect"),
    ("SSTI", "{{1337*7331}}", "arith"),  # 큰 곱이라 페이지에 우연히 있을 가능성이 없다
)


def _with_param(url: str, name: str, value: str) -> str:
    u = urlsplit(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(u.query, keep_blank_values=True)]
    return urlunsplit((u.scheme, u.netloc, u.path, urlencode(q), ""))


def build(url: str, param: str, session: str | None = None) -> list[dict]:
    """baseline 먼저, 이어서 변형들. 반환은 http.request 인자 목록(GET)."""
    original = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)).get(param, "")

    def args(u):
        return {"url": u, "method": "GET", **({"session": session} if session else {})}
    return [args(url)] + [args(_with_param(url, param, original + payload)) for _, payload, _ in PAYLOADS]


def pick_params(endpoint: dict) -> list[str]:
    """식별자로 보이는 매개변수를 먼저, 최대 PARAMS_MAX 개."""
    ids = endpoint.get("id_params") or []
    rest = [p for p in endpoint.get("param_names") or [] if p not in ids]
    return (list(ids) + rest)[:PARAMS_MAX]
