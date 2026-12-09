"""자동 점검 (B) 검증 신호: 탐색이 남긴 fact 가 특정 취약점 클래스를 입증했다고 볼 신호와 일치하는지 판정한다.

LLM 의 "취약하다"는 의견이나 confidence 숫자만으로 확정하지 않는다(CLAUDE.md §7B). 각 취약점 클래스는
의미 있게 따로 정의하며, 범용 정규식 하나로 모든 클래스를 확정하지 않는다. classify_payload() 가 실행에
쓰인 인자에서 알려진 공격 페이로드 시그니처를 찾아 어떤 클래스를 시도했는지 추정하고, SIGNALS 의 해당
checker 가 그 응답(evidence)에서 클래스별 증거를 따로 확인한다. 둘 다 일치해야 매치다 — 반사 하나,
오류 문구 하나만으로는 안 된다.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass

_INJECTION_PATTERNS = {
    # 순서가 중요하다: 한 문자열이 여러 패턴과 맞을 때(예: XXE 의 file:// URI 는 SSRF 의 스킴 패턴과도
    # 맞음) 먼저 나온 것이 이긴다. 더 구조적이고 특정적인 패턴(XXE의 <!ENTITY)을 더 일반적인 패턴(SSRF의
    # 스킴만 보는 것)보다 앞에 둔다.
    "XSS": re.compile(r"<script\b|on(?:error|load|mouseover|focus)\s*=|javascript:", re.I),
    "SQLI": re.compile(r"'\s*(or|and)\s*'?1'?\s*=\s*'?1|\bunion\b\s+\bselect\b|'\s*--|xp_cmdshell", re.I),
    "XXE": re.compile(r"<!ENTITY\s+\S+\s+SYSTEM|<!DOCTYPE[^>]*\bSYSTEM\b", re.I),
    # 흔한 주소(localhost/127.0.0.1)는 일부러 뺐다 — 이 프로젝트 자체의 진단 대상도 그 주소일 수 있어
    # 넣으면 정상 요청까지 전부 SSRF 시도로 오분류한다. 클라우드 메타데이터 주소·위험 스킴만 본다.
    "SSRF": re.compile(r"(file|gopher|dict)://|169\.254\.169\.254|100\.100\.100\.200|"
                       r"metadata\.google\.internal|metadata\.azure\.com", re.I),
    # 템플릿 엔진이 산술식을 평가하는지 보는 산술 프로브(L: 7*7 고정이 아니라 임의의 a*b). 문자열 그대로
    # 반사되는지(평가 안 됨)와 계산된 곱이 나오는지(평가됨)를 checker 가 구분한다.
    "SSTI": re.compile(r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=?\s*\d+\s*\*\s*\d+\s*%>|"
                       r"#\{\s*\d+\s*\*\s*\d+\s*\}"),
    # L: Windows 명령(ver, type …win.ini) 추가. 명령 이름 뒤에 '=' 가 오면 평범한 쿼리 매개변수(`&id=5`)라 제외한다.
    "CMDI": re.compile(r"[;&|]\s*(cat\s+/etc/passwd|id|whoami|uname(?:\s+-a)?|ver|type\s+\S*win\.ini)\b(?!=)|"
                       r"\$\(\s*(id|whoami|uname)[^)]*\)|`\s*(id|whoami|uname)[^`]*`", re.I),
}
_SSTI_PRODUCT = re.compile(r"(?:\{\{|\$\{|<%=?|#\{)\s*(\d+)\s*\*\s*(\d+)\s*(?:\}\}|\}|%>)")


def _flatten_strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _flatten_strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _flatten_strings(v)]
    return []


_METHOD_LINE = re.compile(r"^(POST|PUT|DELETE|PATCH)\s+\S+\s+HTTP/\d", re.M)
_HOST_HEADER = re.compile(r"^Host:\s*([^\r\n]+)", re.M | re.I)
_ORIGIN_HEADER = re.compile(r"^(?:Origin|Referer):\s*([^\r\n]+)", re.M | re.I)
_COOKIE_HEADER = re.compile(r"^Cookie:\s*([^\r\n]+)", re.M | re.I)


_HTTP_TOOL_KEYS = ("method", "headers", "body", "session", "raw")


def http_request_text(args: dict) -> str | None:
    """http.request(UPGRADE_PLAN.md K) 인자를 원시 HTTP 요청 문자열로 그린다 — 기존 원시 요청 파서(CSRF 분류,
    fingerprint v2)가 이 도구에도 그대로 적용되게 한다. `url` 과 K 전용 키가 함께 있을 때만(다른 도구의 url 인자는
    건드리지 않음). Host 는 항상 url 의 호스트다(실행 시에도 그렇게 고정). 세션 값은 모르므로 자리표시자 쿠키를 넣는다
    — CSRF 분류가 '인증된 요청'임을 알아보게."""
    if not isinstance(args, dict) or not isinstance(args.get("url"), str) or \
            not any(k in args for k in _HTTP_TOOL_KEYS):
        return None
    u = urllib.parse.urlsplit(args["url"])
    if isinstance(args.get("raw"), str) and args["raw"].strip():
        text = args["raw"].replace("\r\n", "\n").lstrip("\n")
        head, _, body = text.partition("\n\n")
        lines = head.split("\n")
        headers = [ln for ln in lines[1:] if ln.split(":", 1)[0].strip().lower() != "host"]
        first = lines[0]
    else:
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
        first = f"{str(args.get('method') or 'GET').upper()} {target} HTTP/1.1"
        hdrs = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        headers = [f"{k}: {v}" for k, v in hdrs.items() if str(k).lower() != "host"]
        body = args.get("body") if isinstance(args.get("body"), str) else ""
    if args.get("session"):
        headers.append(f"Cookie: wb_session={{{{session:{args['session']}}}}}")
    return "\r\n".join([first, f"Host: {u.netloc}", *headers]) + "\r\n\r\n" + body


def _raw_http_request(args: dict) -> str | None:
    rendered = http_request_text(args)
    if rendered is not None:
        return rendered if _METHOD_LINE.search(rendered) else None
    for value in _flatten_strings(args):
        if _METHOD_LINE.search(value):
            return value
    return None


def classify_csrf(args: dict) -> bool:
    """CSRF 는 악성 문자열 시그니처가 없다 — '세션은 있지만 출처가 위조됐다'는 요청 구조 자체가 시도의
    증거다. 상태 변경 메서드 + 인증 쿠키(탈취한 세션 재사용의 전제) + 대상 호스트와 다른 Origin/Referer
    세 가지가 모두 있어야 CSRF 시도로 본다. 하나라도 없으면 그냥 평범한 요청일 뿐이다.
    """
    text = _raw_http_request(args)
    if text is None:
        return False
    host_m, cookie_m, origin_m = _HOST_HEADER.search(text), _COOKIE_HEADER.search(text), _ORIGIN_HEADER.search(text)
    if not (host_m and cookie_m and origin_m):
        return False
    origin_host = re.sub(r"^https?://", "", origin_m.group(1).strip(), flags=re.I).split("/")[0].split(":")[0]
    target_host = host_m.group(1).strip().split(":")[0]
    return origin_host.lower() != target_host.lower()


def classify_payload(args: dict) -> str | None:
    """도구 호출 인자에서 알려진 공격 페이로드 시그니처를 찾는다. 모르면 None(이 메커니즘을 쓰지 않는다)."""
    for value in _flatten_strings(args):
        for cand in (value, urllib.parse.unquote_plus(value)):  # GET 쿼리는 URL 인코딩돼 들어온다(X1 프로브에서 드러남)
            for vclass, pattern in _INJECTION_PATTERNS.items():
                if pattern.search(cand):
                    return vclass
    if classify_csrf(args):
        return "CSRF"
    return None


@dataclass(frozen=True)
class SignalResult:
    matched: bool
    reason: str


_SQL_ERROR_SIGNATURES = re.compile(
    r"SQL syntax.*MySQL|Warning.*mysqli?_|ORA-\d{5}|Microsoft SQL Server|"
    r"Unclosed quotation mark|SQLite3?::\w*Exception|PostgreSQL.*ERROR|pg_query\(\)|SQLSTATE\[", re.I)
_ENCODED = re.compile(r"&lt;|&gt;|%3C|%3E|&#x3c;|&#60;", re.I)
# Burp 래퍼는 줄바꿈을 이스케이프된 글자("\r\n", JSON 에 한 번 더 싸이면 "\\r\\n")로 담는다 — 둘 다 받는다
_HEAD_END = re.compile(r"\r\n\r\n|\n\n|(?:\\{1,2}r\\{1,2}n){2}")
_CONTENT_TYPE = re.compile(r"content-type\s*:\s*([^\r\n\\;]+)", re.I)


def response_text(body: bytes) -> str:
    """판정은 **응답만** 보고 한다(L). Burp MCP 는 `HttpRequestResponse{httpRequest=…, httpResponse=…}` 로 요청과
    응답을 한 덩어리로 돌려준다 — 요청 쪽에 든 페이로드를 '응답에 반사됐다'로 보면 XSS·SSTI 가 늘 일치한다(L0 재현).
    래퍼가 아니면(http.request·그 밖의 도구 출력) 그대로."""
    text = body.decode("utf-8", errors="replace")
    marker = text.find("httpResponse=")
    return text[marker + len("httpResponse="):] if marker >= 0 else text


def _split_response(text: str) -> tuple[str | None, str]:
    """(헤더부, 본문). 상태 줄로 시작하는 HTTP 응답이 아니면 헤더를 모른다(None) — 본문 전체로 본다."""
    if not re.match(r"\s*HTTP/\d(?:\.\d)?\s+\d{3}", text):
        return None, text
    m = _HEAD_END.search(text)
    return (text[:m.start()], text[m.end():]) if m else (text, "")


def verify_sqli(args: dict, body: bytes) -> SignalResult:
    """오류 기반 신호: 공격 시그니처가 포함된 요청에 특정 DB 엔진 오류 문구가 뒤따랐는지만 본다.

    일반 500 오류와 구분하기 위해 엔진을 특정하는 문구를 요구한다. 차등(diff)/행동 기반 검증은 아니다 —
    요청·응답 쌍을 비교하는 재현 가능한 검증은 별도 구현이 필요하며, 그 전까지는 이 신호만으로 FAIL 을
    자동 확정하지 않고 사람 검토로 보낸다(worker.py). 같은 오류가 페이로드 없는 기준 응답에도 있으면 worker 가
    불일치로 바꾼다(L, LD3 — 기존 증거로만).
    """
    text = response_text(body)
    m = _SQL_ERROR_SIGNATURES.search(text)
    if not m:
        return SignalResult(False, "DB 엔진을 특정하는 오류 문구 없음(일반 500과 구분 불가)")
    return SignalResult(True, f"SQLi 의심 페이로드를 보낸 요청에서 DB 엔진 오류 문구 발견: '{m.group(0)[:60]}' "
                              "(오류 기반 신호 — 차등/행동 검증 아님)")


_BOOL_TRUE = re.compile(r"'\s*(or|and)\s*'1'\s*=\s*'1", re.I)
_BOOL_FALSE = re.compile(r"'\s*(or|and)\s*'1'\s*=\s*'2", re.I)


def classify_sqli_boolean(args: dict) -> str | None:
    """'1'='1'(참) / '1'='2'(거짓) 같은 불린 기반 SQLi 프로브를 구분한다. 차등 검증의 짝을 찾는 데 쓴다.

    실제 GET 요청에서는 이 리터럴이 URL 인코딩된 채로(`%27%20OR%20...`) args 에 들어온다 — 원문과
    디코딩한 문자열을 둘 다 본다(실제 Burp MCP 트래픽으로 확인한 문제).
    """
    for value in _flatten_strings(args):
        for candidate in (value, urllib.parse.unquote(value)):
            if _BOOL_FALSE.search(candidate):
                return "FALSE"
            if _BOOL_TRUE.search(candidate):
                return "TRUE"
    return None


def _normalize_bool(value):
    if isinstance(value, str):
        decoded = urllib.parse.unquote(value)  # 인코딩된 요청도 같은 정규화 결과가 나오게 디코딩부터 한다
        return _BOOL_FALSE.sub("'1'='BOOL'", _BOOL_TRUE.sub("'1'='BOOL'", decoded))
    if isinstance(value, dict):
        return {k: _normalize_bool(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_bool(v) for v in value]
    return value


def pairing_key(args: dict) -> str | None:
    """참/거짓 리터럴만 같은 값으로 바꾼 뒤, 나머지 인자가 완전히 같은지 보기 위한 정규화 키.

    같은 주입 지점을 겨눈 참/거짓 짝인지 확인하는 용도다 — 엔드포인트·다른 매개변수가 다른 요청끼리
    비교하면 응답이 다른 게 당연해서 차등 신호가 아무 의미도 없다. 불린 프로브가 아니면 None.
    """
    if classify_sqli_boolean(args) is None:
        return None
    return json.dumps(_normalize_bool(args), sort_keys=True, ensure_ascii=False)


def verify_sqli_boolean_diff(true_body: bytes, false_body: bytes, noise: int = 0) -> SignalResult:
    """참/거짓 조건을 제외하면 완전히 같은 요청인데, 응답이 의미 있게 달라지는지만 본다(차등/행동 기반).

    SQL 오류 문구가 전혀 없어도 이 신호만으로 확정할 수 있다 — SQLi 중 유일한 비-오류-기반 신호. 길이
    차이가 너무 작으면(동적 타임스탬프 등 잡음) 우연으로 보고 매치로 치지 않는다. noise 는 페이로드 없는 같은
    지점 응답들끼리의 길이 차이(L, LD3 — worker 가 기존 증거에서 잰다). 그 3배를 넘어야 의미 있는 차이로 본다.
    """
    t, f = response_text(true_body), response_text(false_body)
    if t == f:
        return SignalResult(False, "참/거짓 조건 응답이 완전히 동일함(차이 없음)")
    delta = abs(len(t) - len(f))
    threshold = max(20, int(0.02 * max(len(t), len(f))), 3 * noise)  # 아주 작은 길이 차이는 잡음으로 본다
    if delta < threshold:
        why = f", 기준 응답끼리도 {noise}자 차이" if noise else ""
        return SignalResult(False, f"참/거짓 응답 길이 차이({delta}자)가 잡음 수준이라 판단 보류(기준 {threshold}자{why})")
    return SignalResult(True, f"참({len(t)}자)/거짓({len(f)}자) 조건 응답 길이가 {delta}자 다름 "
                              "(불린 기반 차등 신호 — SQL 오류 문구 없이도 주입 지점이 응답을 바꿈을 시사)")


def verify_xss(args: dict, body: bytes) -> SignalResult:
    """입력이 그대로(인코딩 없이) 응답에 반사됐는지와 그 반사 지점의 문맥을 함께 본다.

    반사 하나만으로는 부족하다(CLAUDE.md §7B) — 보낸 페이로드 문자열이 응답에 바이트 그대로 있어야 하고
    (인과관계), 그 지점이 인코딩돼 있지 않아야 한다(실행 가능한 문맥으로 추정).
    """
    probes = sorted({c for s in _flatten_strings(args) for c in (s, urllib.parse.unquote_plus(s))
                     if _INJECTION_PATTERNS["XSS"].search(c)}, key=len, reverse=True)  # GET 쿼리는 인코딩돼 들어온다
    if not probes:
        return SignalResult(False, "요청 인자에서 XSS 페이로드를 찾지 못함")
    head, text = _split_response(response_text(body))
    if head is not None:  # L: 헤더를 알면 HTML 계열일 때만(LD4: 헤더를 모르면 지금처럼 HTML 로 간주)
        ct = _CONTENT_TYPE.search(head)
        if ct and not re.search(r"html", ct.group(1), re.I):
            return SignalResult(False, f"반사는 됐을 수 있으나 응답이 HTML 이 아님(Content-Type: {ct.group(1).strip()}) — "
                                       "브라우저가 스크립트로 실행하지 않음")
    # 원문 그대로, URL 인코딩을 푼 형태, 그리고 긴 문자열(원시 요청 전체 등) 안의 XSS 조각만 따로 — 인자 전체가
    # 응답에 그대로 있을 리는 없으므로 조각 단위로 찾아야 한다(L: 응답만 보게 되면서 드러남)
    candidates = sorted({p for s in probes for d in (s, urllib.parse.unquote_plus(s))
                         for p in (d, *(m.group(0) for m in _XSS_FRAGMENT.finditer(d)))
                         if _INJECTION_PATTERNS["XSS"].search(p)}, key=len, reverse=True)
    probe, idx = next(((p, text.find(p)) for p in candidates if text.find(p) >= 0), (candidates[0], -1))
    if idx < 0:
        return SignalResult(False, "보낸 페이로드가 응답에 반사되지 않음(인과관계 없음)")
    window = text[max(0, idx - 20):idx + len(probe) + 20]
    if _ENCODED.search(window):
        return SignalResult(False, "페이로드가 반사됐으나 반사 지점이 인코딩되어 있어 실행 불가능으로 판단")
    inert = _inert_context(text, idx, probe)
    if inert:
        return SignalResult(False, f"페이로드가 반사됐으나 {inert} 안이라 스크립트로 실행되지 않음(빠져나오는 문자열 없음)")
    return SignalResult(True, f"보낸 페이로드 '{probe[:60]}' 가 인코딩 없이 응답에 그대로 반사됨(실행 가능한 문맥으로 추정)")


_XSS_FRAGMENT = re.compile(r"(?:</\w+>)?<script\b[^>]*>.*?</script\s*>|(?:</\w+>)?<[a-z][^<>]*\bon(?:error|load|"
                           r"mouseover|focus)\s*=[^<>]*>|javascript:[^\s\"'<>&]+", re.I | re.S)
_INERT_TAGS = ("textarea", "title", "noscript", "xmp", "noembed", "iframe", "plaintext")


def _inert_context(text: str, idx: int, probe: str) -> str | None:
    """반사 지점이 HTML 이 해석하지 않는 문맥(주석, 원시 텍스트 요소) 안인지. 페이로드 자신이 그 문맥을 닫고
    나오면(예: '</textarea><script>…') 실행 가능하므로 None."""
    before, low_probe = text[:idx].lower(), probe.lower()
    if before.rfind("<!--") > before.rfind("-->") and "-->" not in low_probe:
        return "HTML 주석"
    for tag in _INERT_TAGS:
        if before.rfind(f"<{tag}") > before.rfind(f"</{tag}") and f"</{tag}" not in low_probe:
            return f"<{tag}> 요소"
    return None


_STATUS_LINE = re.compile(r"HTTP/\d\.\d\s+(\d{3})")  # 줄 시작 고정 안 함: Burp MCP 는 응답을
# HttpRequestResponse{...httpResponse=HTTP/1.1 200 ...} 형태로 감싸서 줄바꿈 없이 돌려준다(실측). 요청
# 줄의 "HTTP/1.1" 뒤에는 숫자 3자리가 오지 않으므로 줄 위치를 안 봐도 요청/응답을 혼동하지 않는다.
_REJECTION_MARKERS = re.compile(r"\b(csrf|forbidden|invalid.{0,10}token|cross.site|same.origin|access denied)\b", re.I)
# L: 3xx 는 성공으로 치지 않는다 — 세션이 없거나 거부돼 로그인 화면으로 튕긴 302 가 가장 흔하다(L0 재현).
_SUCCESS_CODES = {200, 201, 202, 204}


def verify_csrf(args: dict, body: bytes) -> SignalResult:
    """위조된 Origin/Referer + 쿠키로 보낸 상태 변경 요청이 거부 신호 없이 성공 코드를 받았는지만 본다.

    단일 요청 기반 근사치다 — 정상 토큰을 포함한 요청과 비교하는 차등(diff) 검증은 아니다. 성공 코드
    하나만으로는 다른 이유로 200 이 나왔을 가능성을 배제할 수 없어 흔한 거부 문구의 부재까지 함께
    보지만, 그래도 SQLi/XSS 보다 약한 신호다 — worker.py 는 이 신호만으로 체크리스트 FAIL 을 확정하지
    않는다(CLAUDE.md §7B).
    """
    text = response_text(body)
    m = _STATUS_LINE.search(text)
    if not m:
        return SignalResult(False, "응답에서 상태 코드를 찾지 못함")
    status = int(m.group(1))
    if 300 <= status < 400:
        return SignalResult(False, f"상태 {status} 리다이렉트 — 로그인 화면으로 튕긴 것일 수 있어 성공으로 보지 않음")
    if status not in _SUCCESS_CODES:
        return SignalResult(False, f"요청이 성공 코드를 받지 못함(상태 {status})")
    rej = _REJECTION_MARKERS.search(text)
    if rej:
        return SignalResult(False, f"성공 코드({status})이지만 응답에 거부 관련 문구 '{rej.group(0)}' 가 있어 보류")
    return SignalResult(True, f"위조된 Origin/Referer + 쿠키로 보낸 상태 변경 요청이 거부 문구 없이 상태 {status} "
                              "받음(단일 요청 근사치 — 정상 토큰과의 차등 비교 아님)")


_WIN_INI = r"; for 16-bit app support|\[fonts\]\s*(?:\r?\n|\\r\\n|\\n)"  # Windows 내부 파일(win.ini) 고유 내용
_SSRF_EVIDENCE = re.compile(
    r"ami-id|iam/security-credentials|computeMetadata|instance/service-accounts|"
    r"compute/metadata|root:[^\r\n]*:0:0:|" + _WIN_INI, re.I)


def verify_ssrf(args: dict, body: bytes) -> SignalResult:
    """주소가 요청에 있다는 사실만으로는 서버가 실제로 그걸 가져왔다는 증거가 안 된다(리다이렉트를
    막거나 SSRF 방화벽이 있을 수 있음) — 클라우드 메타데이터 응답 키나 /etc/passwd 같은, 내부 자원에만
    있는 고유한 내용이 응답에 그대로 있어야 한다.
    """
    text = response_text(body)
    m = _SSRF_EVIDENCE.search(text)
    if not m:
        return SignalResult(False, "내부/메타데이터 자원 고유의 내용이 응답에 없음(서버가 실제로 가져왔다는 증거 없음)")
    return SignalResult(True, f"SSRF 의심 주소로 보낸 요청의 응답에 내부 자원 고유 내용 발견: '{m.group(0)[:60]}'")


def verify_ssti(args: dict, body: bytes) -> SignalResult:
    """보낸 산술 표현식 문자열이 그대로 반사됐는지가 아니라, 평가된 곱이 응답에 있는지를 본다.

    '{{a*b}}' 문자열이 그대로 보이면 템플릿이 평가하지 않고 에코한 것뿐이다 — 계산된 값만 있어야 인과관계가
    성립한다(L: 7*7 고정이 아니라 임의의 a*b). 곱이 흔한 수(예: 49)면 페이지에 우연히 있을 수 있다는 한계는 그대로
    남는다 — LD2 로 그 경우도 일치로 두되 사유에 적는다. 큰 수(예: 1337*7331)를 쓰면 이 한계가 사라진다.
    """
    exprs = [m for s in _flatten_strings(args) for c in (s, urllib.parse.unquote_plus(s))
             for m in _SSTI_PRODUCT.finditer(c)]
    if not exprs:
        return SignalResult(False, "요청 인자에서 SSTI 산술 프로브를 찾지 못함")
    text = response_text(body)
    m = exprs[0]
    probe, product = m.group(0), str(int(m.group(1)) * int(m.group(2)))
    if probe in text:
        return SignalResult(False, "보낸 표현식이 그대로 반사됨(평가되지 않고 에코된 것으로 추정)")
    if not re.search(rf"(?<!\d){product}(?!\d)", text):
        return SignalResult(False, f"평가된 결과값({product})이 응답에 없음(인과관계 없음)")
    weak = " — 흔한 수라 페이지에 우연히 있을 가능성은 배제하지 못함" if len(product) <= 3 else ""
    return SignalResult(True, f"템플릿 표현식 '{probe}' 가 그대로 반사되지 않고 평가된 결과({product})로 응답에 나타남"
                              f"(산술 평가 신호{weak})")


_XXE_EVIDENCE = re.compile(r"root:[^\r\n]*:0:0:|" + _WIN_INI, re.I)


def verify_xxe(args: dict, body: bytes) -> SignalResult:
    """엔티티 선언을 보냈다는 사실만으로는 부족하다 — 그 엔티티가 실제로 해석(expand)돼 응답에 내부 파일
    내용(예: /etc/passwd)이 그대로 나타나야 한다.
    """
    text = response_text(body)
    m = _XXE_EVIDENCE.search(text)
    if not m:
        return SignalResult(False, "엔티티가 해석된 내부 파일 내용(예: /etc/passwd)이 응답에 없음")
    return SignalResult(True, f"XXE 의심 엔티티 선언을 보낸 요청의 응답에 해석된 내부 파일 내용 발견: '{m.group(0)[:60]}'")


# L: 보낸 명령과 그 명령 고유의 출력이 짝이 맞아야 한다. 예전엔 어떤 명령을 보냈든 응답 어딘가의 커널 버전
# 문자열("Linux server 5.15.0")만으로 일치했다(L0 재현).
_CMD_PAIRS = [
    ("id", re.compile(r"\bid\b(?!=)", re.I), re.compile(r"uid=\d+\([^)]+\)\s+gid=\d+", re.I)),
    ("cat /etc/passwd", re.compile(r"/etc/passwd", re.I), re.compile(r"root:[^\r\n]*:0:0:", re.I)),
    ("uname", re.compile(r"\buname\b", re.I), re.compile(r"\b(Linux|Darwin)\s+\S+\s+\d+\.\d+\.\d+", re.I)),
    ("whoami(Windows)", re.compile(r"\bwhoami\b", re.I), re.compile(r"nt authority\\|iis apppool\\", re.I)),
    ("type win.ini", re.compile(r"win\.ini", re.I), re.compile(_WIN_INI, re.I)),
    ("ver", re.compile(r"[;&|]\s*ver\b(?!=)", re.I), re.compile(r"Microsoft Windows \[Version \d", re.I)),
]


def verify_cmdi(args: dict, body: bytes) -> SignalResult:
    """셸 메타문자 뒤에 명령 이름이 있다는 사실만으로는 부족하다 — **보낸 그 명령** 고유의 출력 형태(id 의
    uid=.../gid=..., uname 의 커널 문자열, /etc/passwd 내용, Windows 의 whoami·win.ini·ver)가 응답에 있어야 한다.
    """
    sent = " ".join(c for s in _flatten_strings(args) for c in (s, urllib.parse.unquote_plus(s)))
    text = response_text(body)
    tried = []
    for name, cmd, evidence in _CMD_PAIRS:
        if not cmd.search(sent):
            continue
        tried.append(name)
        m = evidence.search(text)
        if m:
            return SignalResult(True, f"명령 주입 페이로드({name})의 고유 출력이 응답에 있음: '{m.group(0)[:60]}'")
    if not tried:
        return SignalResult(False, "보낸 명령을 특정하지 못함(id/cat /etc/passwd/uname/whoami/type win.ini/ver)")
    return SignalResult(False, f"보낸 명령({', '.join(tried)})의 고유 출력이 응답에 없음")


# ── 시간 기반(블라인드) 신호 ──────────────────────────────────────────────────────────────
# 응답 내용이 아니라 응답 시간으로 본다. 요청에 든 지연 페이로드(SLEEP/pg_sleep/WAITFOR/sleep N)를 뽑고, 실제 응답
# 시간이 그만큼 늘었는지를 같은 지점의 대조 응답과 비교한다(worker 가 기존 증거에서 찾음 — 추가 요청 없음).
TIME_MAX_S = 15  # 이보다 긴 지연 페이로드는 정책이 실행을 거부한다(§8 자원 제한)


def _waitfor_seconds(text: str) -> float:
    parts = [float(p) for p in text.split(":")]
    return sum(p * m for p, m in zip(reversed(parts), (1, 60, 3600)))


_TIME_PATTERNS = (
    ("SQLI", re.compile(r"\b(?:pg_)?sleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)", re.I), float),
    ("SQLI", re.compile(r"\bwaitfor\s+delay\s*'\s*(\d+(?::\d+){0,2})\s*'", re.I), _waitfor_seconds),
    ("CMDI", re.compile(r"(?:[;&|`]|\$\()\s*sleep\s+(\d+(?:\.\d+)?)\b", re.I), float),
)


def _decoded(args: dict) -> list[str]:
    return [urllib.parse.unquote_plus(v) for v in _flatten_strings(args)]


def time_probe(args: dict) -> tuple[str, float] | None:
    """(취약점 분류, 지연 초). 지연 페이로드가 없으면 None."""
    for text in _decoded(args):
        for vclass, pattern, to_s in _TIME_PATTERNS:
            m = pattern.search(text)
            if m:
                return vclass, to_s(m.group(1))
    return None


def time_key(args: dict) -> str | None:
    """지연 숫자만 같은 자리표시자로 바꾼 정규화 키 — 같은 주입 지점의 짝(다른 지연 값)인지 보는 용도."""
    if time_probe(args) is None:
        return None
    out = []
    for text in _decoded(args):
        for _, pattern, _ in _TIME_PATTERNS:
            text = pattern.sub(lambda m: m.group(0).replace(m.group(1), "N"), text)
        out.append(text)
    return json.dumps(out, ensure_ascii=False)


@dataclass(frozen=True)
class TimeSignal:
    matched: bool
    strong: bool  # True = 대조 응답까지 통과(규칙 확정), False = 대조가 없어 사람 검토
    reason: str


def verify_time_delay(delay_s: float, elapsed_s: float, controls: list[tuple[float, float]]) -> TimeSignal:
    """controls: [(그 대조 요청의 지연 초(페이로드 없으면 0), 그 응답 시간 초)]. 지연 호출이 선언한 지연의 80% 이상
    걸렸고, 모든 대조 대비 늘어난 시간이 (지연 차이)의 80% 이상일 때만 일치. 대조가 없으면 일치하되 strong=False."""
    if elapsed_s < 0.8 * delay_s:
        return TimeSignal(False, False, f"응답 시간 {elapsed_s:.1f}초가 선언한 지연 {delay_s:g}초에 못 미침")
    for ref_delay, ctrl in controls:
        gap = delay_s - ref_delay
        if gap > 0 and elapsed_s - ctrl < 0.8 * gap:
            return TimeSignal(False, False, f"대조 응답({ref_delay:g}초 지연 요청)도 {ctrl:.1f}초 걸려 지연이 페이로드 탓인지 "
                                            f"알 수 없음(호출 {elapsed_s:.1f}초)")
    if controls:
        slowest = max(c for _, c in controls)
        return TimeSignal(True, True, f"지연 {delay_s:g}초 페이로드 응답 {elapsed_s:.1f}초, 같은 지점 대조 응답 최대 "
                                      f"{slowest:.1f}초 (시간 기반 신호 — 대조 {len(controls)}건 통과)")
    return TimeSignal(True, False, f"지연 {delay_s:g}초 페이로드 응답 {elapsed_s:.1f}초 — 같은 지점의 대조 응답이 "
                                   "없어 서버가 원래 느린 것과 구분하지 못함(사람 검토 필요)")


SIGNALS = {"SQLI": verify_sqli, "XSS": verify_xss, "CSRF": verify_csrf, "SSRF": verify_ssrf,
          "SSTI": verify_ssti, "XXE": verify_xxe, "CMDI": verify_cmdi}
REMEDIATION = {
    "SQLI": "매개변수화된 쿼리(prepared statement)를 쓰고 사용자 입력을 SQL 문자열에 직접 연결하지 않는다.",
    "XSS": "출력 문맥에 맞는 인코딩(HTML/속성/URL/JS)을 적용하고 사용자 입력을 신뢰하지 않는다.",
    "CSRF": "상태 변경 요청에 예측 불가능한 CSRF 토큰을 요구하고 서버에서 Origin/Referer 를 검증하며, "
            "민감한 액션의 쿠키에는 SameSite=Strict/Lax 를 적용한다.",
    "SSRF": "사용자 입력 URL로 서버가 직접 요청하지 않도록 목적지 허용 목록(allowlist)을 적용하고, "
            "내부망·링크로컬·클라우드 메타데이터 주소로의 요청을 차단한다.",
    "SSTI": "사용자 입력을 템플릿 문자열로 직접 렌더링하지 말고, 템플릿과 데이터를 분리해 "
            "logic-less/sandboxed 템플릿 엔진만 사용한다.",
    "XXE": "XML 파서에서 외부 엔티티·DTD 처리를 비활성화한다(예: 파서의 external-general-entities, "
          "disallow-doctype-decl 옵션).",
    "CMDI": "사용자 입력으로 셸 명령을 구성하지 말고, 셸을 거치지 않는 API(예: execve 계열)에 인자를 "
           "배열로 전달한다.",
}


def check(args: dict, body: bytes) -> tuple[str, SignalResult] | None:
    """(취약점 클래스, 신호 결과). 알려진 페이로드가 없으면 None(신호 확인 대상이 아님)."""
    vclass = classify_payload(args)
    if vclass is None or vclass not in SIGNALS:
        return None
    return vclass, SIGNALS[vclass](args, body)
