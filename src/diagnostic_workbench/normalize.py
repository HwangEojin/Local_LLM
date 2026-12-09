"""X14: 도구 출력 정규화 — 발췌(W2)와 타입 있는 관찰.

관찰은 **증거 원문에서 Python 이 뽑은 것만** 담는다(LLM 값 아님, CLAUDE.md §8-5). 형태는 fact payload 의
`observations: [{type, ...}]`. 종류: endpoint, status_class, redirect, set_cookie, tech, auth_scheme,
reflected_param. 비밀 값은 담지 않는다 — 쿠키는 이름·플래그만, 나머지는 호출한 쪽이 redact 를 한 번 더 건다.
지금은 `http.request` 응답만 해석한다(다른 도구는 지금처럼 앞부분 발췌, 관찰 없음).
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

EXCERPT_BYTES = 600
_HEAD_BUDGET = 260  # 상태줄 + 선택 헤더가 쓰는 글자 수 상한 — 나머지는 본문 몫
_KEEP_HEADERS = ("content-type", "location", "server", "x-powered-by", "www-authenticate")
_ID_NAME = re.compile(r"(?i)(^|[_\-.])(id|uid|uuid|guid)$|^(user|account|order|doc|file|invoice)[_\-]?(id|no|num)?$")
_ID_VALUE = re.compile(r"^(\d{1,18}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")
_VERSIONED = re.compile(r"^([A-Za-z][\w.\-]*)/([\w.\-]+)")


def split_http(data: bytes):
    """`HTTP/x.y 상태 사유` 로 시작하면 (상태줄, [(헤더, 값)], 본문 bytes), 아니면 None."""
    if not data.startswith(b"HTTP/"):
        return None
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = data.partition(b"\n\n")
    lines = head.decode("utf-8", "replace").splitlines()
    parts = lines[0].split(None, 2)
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    headers = [tuple(x.strip() for x in l.split(":", 1)) for l in lines[1:] if ":" in l]
    return lines[0], headers, body


def excerpt(tool: str, data: bytes, limit: int = EXCERPT_BYTES) -> tuple[str, bool]:
    """다음 계획이 읽는 발췌와 잘림 여부. HTTP 는 헤더가 600바이트를 다 먹어 본문이 안 보이던 문제(W2)를
    상태줄 + 선택 헤더(예산 분리) + 본문 앞부분으로 해결한다. 그 밖의 도구는 앞부분 그대로."""
    parsed = split_http(data) if tool == "http.request" else None
    if parsed is None:
        return data[:limit].decode("utf-8", errors="replace"), len(data) > limit
    status, headers, body = parsed
    head = [status]
    for name, value in headers:
        low = name.lower()
        if low in _KEEP_HEADERS:
            head.append(f"{name}: {value[:120]}")
        elif low == "set-cookie":  # 값은 비밀일 수 있어 이름만
            head.append(f"Set-Cookie: {value.split('=', 1)[0].strip()}=…")
    head_text = "\n".join(head)[:_HEAD_BUDGET]
    room = max(limit - len(head_text) - 2, 0)
    text = body.decode("utf-8", errors="replace")
    return head_text + "\n\n" + text[:room], len(text) > room


def _flags(set_cookie: str) -> list[str]:
    attrs = [a.strip().lower() for a in set_cookie.split(";")[1:]]
    out = [f for f in ("secure", "httponly") if f in attrs]
    out += [a for a in attrs if a.startswith("samesite=")]
    return out


def observations(tool: str, args: dict, data: bytes) -> list[dict]:
    """http.request 응답에서 타입 있는 관찰을 뽑는다. 해석 못 하면 빈 목록."""
    if tool != "http.request":
        return []
    parsed = split_http(data)
    if parsed is None:
        return []
    status_line, headers, body = parsed
    code = int(status_line.split()[1])
    url = urlsplit(str(args.get("url", "")))
    method = str(args.get("method", "GET")).upper()
    params = parse_qsl(url.query, keep_blank_values=True)
    obs: list[dict] = [{
        "type": "endpoint", "method": method, "path": url.path or "/", "url": str(args.get("url", ""))[:2000],
        **({"session": args["session"]} if args.get("session") else {}),
        "param_names": sorted({k for k, _ in params}),
        "id_params": sorted({k for k, v in params if _ID_NAME.search(k) or _ID_VALUE.match(v)}),
    }, {"type": "status_class", "code": code, "class": f"{code // 100}xx"}]
    hdr = {}
    for k, v in headers:
        hdr.setdefault(k.lower(), []).append(v)
    loc = (hdr.get("location") or [None])[0]
    if loc and 300 <= code < 400:
        host = urlsplit(loc).hostname
        obs.append({"type": "redirect", "location": loc[:300], "offsite": bool(host and host != url.hostname)})
    for sc in hdr.get("set-cookie", []):
        name = sc.split("=", 1)[0].strip()
        if name:
            obs.append({"type": "set_cookie", "name": name, "flags": _flags(sc)})
    for key in ("server", "x-powered-by"):
        for v in hdr.get(key, [])[:1]:
            m = _VERSIONED.match(v.strip())
            obs.append({"type": "tech", "name": m.group(1) if m else v.strip()[:60], "version": m.group(2) if m else None,
                        "source": key})
    for v in hdr.get("www-authenticate", [])[:1]:
        obs.append({"type": "auth_scheme", "scheme": (v.split(None, 1) or [""])[0][:40]})
    text = body[:20000].decode("utf-8", errors="replace")
    for k, v in params:  # 4자 이상 값이 응답 본문에 그대로 돌아오면 반사 후보(판정은 signals 가 따로 한다)
        if len(v) >= 4 and v in text:
            obs.append({"type": "reflected_param", "param": k})
    return obs
