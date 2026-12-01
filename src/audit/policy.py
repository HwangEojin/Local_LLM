"""정책 엔진: LLM과 독립적으로 동작한다. 실행 가능한 것을 결정하고 나머지는 모두 거부한다."""
from __future__ import annotations

import ipaddress
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from . import schemas
from .models import ConfigError, PolicyDenied, Target, ToolSpec

_WILDCARD = re.compile(r"^\*\.(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", re.I)


def host_matches(host: str | None, target: Target) -> bool:
    """호스트(이름 또는 IP 리터럴, 포트가 붙어 있으면 떼고)가 대상 범위 안인가(UPGRADE_PLAN.md N).

    - host 대상: 정확한 이름. 값이 `*.도메인` 이면 그 서브도메인만(어느 깊이든) — 도메인 자체(apex)는 아니다(ND2).
    - url 대상: 그 URL 의 호스트 이름과 정확히 같을 때.
    - cidr 대상: 범위 안의 **IP 리터럴만**(ND4) — 호스트 이름은 해석 결과가 바뀌면 범위를 벗어날 수 있어 받지 않는다.
    범위 판정이 필요한 모든 곳(정책 인자 검사, 리다이렉트 도착지, Burp 결과 필터, 기록 프록시)이 이 함수 하나를 쓴다.
    """
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and "]" in h:  # [::1]:8080
        h = h[1:h.index("]")]
    elif h.count(":") == 1:  # 이름:포트 (IPv6 는 콜론이 여럿이라 건드리지 않음)
        h = h.split(":")[0]
    if not h or "*" in h:
        return False
    if target.type == "cidr":
        try:
            return ipaddress.ip_address(h) in ipaddress.ip_network(target.value, strict=False)
        except ValueError:
            return False
    if target.type == "host":
        allowed = target.value.lower().rstrip(".")
    elif target.type == "url":
        allowed = (urlsplit(target.value).hostname or "").lower()
    else:
        return False
    if allowed.startswith("*."):
        base = allowed[2:]
        return h.endswith("." + base)
    return h == allowed

_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[PRIVATE KEY REDACTED]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ****"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA****"),
    (re.compile(r"(?i)((?:\w*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)"
                r"[\"']?\s*[=:]\s*[\"']?)[^\s\"',;}]+"), r"\1****"),
    # K(UPGRADE_PLAN.md): 세션 쿠키·인증 헤더 값. 원시 헤더 줄 형태와 JSON(헤더 객체) 형태 둘 다.
    (re.compile(r"(?im)^((?:set-)?cookie\s*:\s*|(?:proxy-)?authorization\s*:\s*)[^\r\n]+"), r"\1****"),
    (re.compile(r"(?i)(\"(?:set-)?cookie\"\s*:\s*\"|\"(?:proxy-)?authorization\"\s*:\s*\")[^\"]*"), r"\1****"),
]


def mask_secrets(text: str) -> str:
    for pat, repl in _SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text


def secret_values(text: str) -> set[str]:
    """증거 원문에서 마스킹 대상 비밀 값(비밀번호, 토큰, 키 등) 자체를 찾는다."""
    values = set()
    for pat, _ in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            whole = m.group(0)
            prefix = m.group(1) if m.lastindex and whole.startswith(m.group(1)) else ""
            val = whole[len(prefix):].strip(" \t\"'=:")
            if len(val) >= 4:
                values.add(val)
    return values


def redact(text: str, values: set[str]) -> str:
    """text 안에 나타나는 알려진 비밀 값을 가린다(LLM 이 근거에 값을 그대로 인용하는 경우 대비)."""
    for v in sorted(values, key=len, reverse=True):
        text = text.replace(v, "****")
    return mask_secrets(text)


def is_loopback_url(url: str) -> bool:
    return (urlsplit(url).hostname or "").lower() in ("127.0.0.1", "localhost", "::1")


class Policy:
    def __init__(self, scope: dict, home: Path, today: date | None = None):
        self.scope = scope
        self.home = Path(home)
        if (today or date.today()) > date.fromisoformat(scope["valid_until"]):
            raise ConfigError(f"scope 가 {scope['valid_until']} 에 만료됨")
        self.targets: dict[str, Target] = {}
        for t in scope["targets"]:
            if t["target_id"] in self.targets:
                raise ConfigError(f"target_id 중복: {t['target_id']}")
            value = t["value"]
            if t["type"] == "path":
                p = Path(value)
                p = (p if p.is_absolute() else self.home / p).resolve()
                if not p.exists():
                    raise ConfigError(f"scope 의 경로 대상이 존재하지 않음: {p}")
                value = str(p)
            elif t["type"] == "url" and urlsplit(value).scheme not in ("http", "https"):
                raise ConfigError(f"url 대상은 http(s) 여야 함: {value}")
            elif t["type"] == "cidr":
                try:
                    value = str(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    raise ConfigError(f"cidr 대상 값이 IP 대역이 아님: {value}") from None
            if "*" in value and not (t["type"] == "host" and _WILDCARD.match(value)):
                # 와일드카드는 host 대상의 맨 앞 '*.' 한 번만, 그리고 '*.com' 처럼 최상위 도메인 하나만 남는 건 거부
                raise ConfigError(f"와일드카드는 host 대상의 '*.도메인.최상위' 형태만 허용함: {value}")
            self.targets[t["target_id"]] = Target(t["target_id"], t["type"], value, t.get("platform"),
                                                  t.get("company") or "")

    def target(self, target_id: str) -> Target:
        if target_id not in self.targets:
            raise PolicyDenied(f"대상 '{target_id}' 은(는) 승인된 범위에 없음")
        return self.targets[target_id]

    # ---- 범위 검사: 각 함수는 실행기가 사용해야 할 정규화된 값을 반환한다
    def check_path(self, value: str, target: Target) -> str:
        if target.type != "path":
            raise PolicyDenied(f"{target.type} 대상에는 경로 인자를 사용할 수 없음")
        p = Path(value)
        resolved = (p if p.is_absolute() else self.home / p).resolve()  # 심볼릭 링크/정션을 따라가 실제 경로를 구한다
        root = Path(target.value)
        if resolved != root and not resolved.is_relative_to(root):
            raise PolicyDenied(f"경로가 범위를 벗어남: {value} -> {resolved}")
        return str(resolved)

    def check_host(self, value: str, target: Target) -> str:
        if not host_matches(value, target):
            raise PolicyDenied(f"호스트 '{value}' 은(는) 대상 {target.target_id} 의 범위 내 호스트가 아님")
        return value.strip()

    def check_url(self, value: str, target: Target) -> str:
        u = urlsplit(value)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise PolicyDenied(f"잘못된 url: {value}")
        if target.type in ("host", "cidr"):
            ok = host_matches(u.hostname, target)
        elif target.type == "url":
            t = urlsplit(target.value)
            ok = (u.scheme, u.netloc.lower()) == (t.scheme, t.netloc.lower()) and \
                u.path.startswith(t.path or "/")
        else:
            ok = False
        if not ok:
            raise PolicyDenied(f"url '{value}' 은(는) 대상 {target.target_id} 의 범위 밖임")
        return value

    # ---- 도구 호출
    def authorize(self, spec: ToolSpec | None, tool_name: str, args: dict, target: Target) -> dict:
        """범위 내로 정규화된 인자를 반환하거나 PolicyDenied를 발생시킨다. 승인 요구 여부(위험도 게이트 삭제,
        CLAUDE.md §8, 2026-11)는 여기서 결정하지 않는다 — diagnostic_workbench.policy.decide() 가 인터셉트
        규칙(ask/deny)으로만 정한다."""
        if spec is None:
            raise PolicyDenied(f"도구 '{tool_name}' 은(는) 등록/허용되지 않음")
        if not isinstance(args, dict):
            raise PolicyDenied("도구 인자는 객체여야 함")
        try:
            errs = schemas.validate(args, spec.args_schema)
        except schemas.SchemaError as e:
            raise PolicyDenied(f"도구 '{spec.name}' 의 스키마를 지원하지 않음: {e}") from None
        if errs:
            raise PolicyDenied(f"'{spec.name}' 의 인자가 잘못됨: {'; '.join(errs)}")
        clean = dict(args)
        for arg, kind in spec.scope_args.items():
            if arg in clean:
                if not isinstance(clean[arg], str):
                    raise PolicyDenied(f"범위 검사 인자 '{arg}' 는 문자열이어야 함")
                clean[arg] = getattr(self, f"check_{kind}")(clean[arg], target)
        return clean
