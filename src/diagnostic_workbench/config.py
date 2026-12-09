"""설정: PostgreSQL DSN 은 환경 변수(.env 포함)에서만, 나머지는 기존 audit 설정 + 선택적 workbench.json.

기존 config/settings.json, scope.json, mcp_servers.json 은 audit.config 로 그대로 읽는다.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from audit import config as audit_config
from audit import schemas
from audit.models import ConfigError

DSN_ENV = "WORKBENCH_PG_DSN"
_POS = {"type": "integer", "minimum": 1}
BUDGET = {"type": "object", "additionalProperties": False,
          "properties": {"max_tasks": _POS, "max_tool_calls": _POS, "timeout_s": _POS,
                         "max_explorations": {"type": "integer", "minimum": 0},
                         # 체크리스트 도구 호출(max_tool_calls)과 완전히 분리된 탐색 전용 호출 예산.
                         # 탐색이 이 pool 을 다 써도 체크리스트 쪽 호출은 그대로 남는다(CLAUDE.md §2).
                         "max_tool_calls_exploration": _POS}}
WORKBENCH = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "exclude": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "lease_s": _POS, "max_attempts": _POS, "approval_ttl_h": _POS,
        "min_call_interval_ms": {"type": "integer", "minimum": 0},
        "workers": {"type": "integer", "minimum": 1, "maximum": 8},  # X3: 병렬 worker 스레드 수(기본 1 = 지금 동작)
        "nmap_path": {"type": "string", "minLength": 1},
        "testssl_path": {"type": "string", "minLength": 1},
        "enrich_enabled": {"type": "boolean"},  # 기본 꺼짐: 켜면 매 계획 주기마다 host/url 자산에
                                                 # DNS 조회/HTTP HEAD 를 자동으로 건다(enrich.py)
        # J(UPGRADE_PLAN.md): 탐색 작업 1건 안에서 Worker LLM 이 후속 단계를 이어가는 루프. 기본 켜짐(JD2).
        "multi_step_tasks": {"type": "boolean"},
        # S2-5(UPGRADE_PLAN.md): classic = 지금 동작, operator = 제안마다 가설 필수 + 진척 없는 작업 종료(정체 K단계)
        "agent_layout": {"enum": ["classic", "operator"]},
        # S4(측정): 에이전트 구조 변경(S2-1~S2-4)을 개별로 끄고 비교하기 위한 스위치. 기본값 = 전부 켜짐(현재 동작).
        "coverage_reviews_max": {"type": "integer", "minimum": 0},
        "worker_findings": {"type": "boolean"}, "hypotheses": {"type": "boolean"},
        # O(UPGRADE_PLAN.md): 외부 진단 도구 경로(없으면 PATH·data/tools 에서 찾고, 그래도 없으면 등록하지 않음)
        "sqlmap_path": {"type": "string", "minLength": 1}, "nuclei_path": {"type": "string", "minLength": 1},
        "ffuf_path": {"type": "string", "minLength": 1}, "interactsh_path": {"type": "string", "minLength": 1},
        "wordlists_dir": {"type": "string", "minLength": 1},
        # 자체 호스팅 interactsh 서버만(공개 서버는 콜백이 제3자를 거치므로 등록하지 않음)
        "interactsh_server": {"type": "string", "pattern": "^https?://[^\\s/]+/?$"},
        # H6: 진단 프록시의 업스트림 프록시. 없으면 직접 연결(OS 의 HTTP(S)_PROXY 환경 변수는 따르지 않는다).
        "upstream_proxy": {"type": "string", "pattern": "^https?://[^\\s/]+(:\\d+)?/?$"},
        "budget": BUDGET,
    },
}
_EXT_TOOL_KEYS = ("sqlmap_path", "nuclei_path", "ffuf_path", "interactsh_path", "wordlists_dir", "interactsh_server")
DEFAULT_BUDGET = {"max_tasks": 2000, "max_tool_calls": 500, "timeout_s": 3600,
                  "max_tool_calls_exploration": 50}


@dataclass
class Config:
    home: Path
    settings: audit_config.Settings
    dsn: str
    exclude: list[str]
    lease_s: int
    max_attempts: int
    approval_ttl_h: int
    budget: dict
    min_call_interval_ms: int = 0  # 도구 호출 사이 최소 간격(요청 속도 제한)
    nmap_path: str | None = None    # 없으면 PATH 와 기본 설치 경로에서 찾는다
    testssl_path: str | None = None  # testssl.sh 스크립트 경로(없으면 재협상 점검 도구를 등록하지 않음)
    enrich_enabled: bool = False  # 기본 꺼짐: 기존 실행·테스트의 동작을 바꾸지 않는다(명시적 옵트인)
    intercept_rules: list = None  # config/intercept_rules.json(선택). None 이면 load() 가 [] 로 채운다
    upstream_proxy: str | None = None  # H6: 진단 프록시의 업스트림 프록시(명시할 때만). 환경 변수는 안 따름
    multi_step_tasks: bool = True  # J: 탐색 작업 안의 후속 단계 루프(JD2 기본 켜짐, 단계 수 상한 없음 — JD1)
    ext_tools: dict = None  # O: sqlmap_path/nuclei_path/ffuf_path/interactsh_path/wordlists_dir/interactsh_server
    agent_layout: str = "classic"  # S2-5: classic | operator
    coverage_reviews_max: int = 2  # S2-3 SD4. 0 = Coverage critic 끔
    worker_findings: bool = True   # S2-1. 끄면 worker 단계 스키마·프롬프트에서 finding 이 빠진다
    hypotheses: bool = True        # S2-4. 끄면 가설 원장을 만들지도 planner 에 보이지도 않는다
    workers: int = 1               # X3: 1 이면 coordinator 가 직접 실행(지금 동작), N>1 이면 보조 worker 스레드 N-1 개

    @property
    def stop_file(self) -> Path:  # 전체 중지 스위치: 이 파일이 있으면 모든 도구 호출을 거부한다
        return self.home / "data" / "STOP"

    @property
    def migrations_dir(self) -> Path:
        return Path(__file__).resolve().parents[2] / "migrations"  # 저장소 루트(--home 과 무관)

    @property
    def evidence_dir(self) -> Path:
        return self.settings.path("evidence_dir")


def _load_dotenv(path: Path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def load(home: str | None) -> Config:
    root = audit_config.resolve_home(home)
    _load_dotenv(root / ".env")
    dsn = os.environ.get(DSN_ENV, "").strip()
    if not dsn:
        raise ConfigError(f"환경 변수 {DSN_ENV} 가 없음. .env 또는 환경 변수에 PostgreSQL 연결 문자열을 설정하세요 "
                          "(.env.example 참고)")
    wb_path = root / "config" / "workbench.json"
    wb = audit_config.load_json(wb_path, WORKBENCH) if wb_path.exists() else {}
    settings = audit_config.load_settings(root)
    budget = {**DEFAULT_BUDGET, "max_tool_calls": settings.limits["max_tool_calls_per_run"],
              "timeout_s": settings.limits["run_timeout_s"], **wb.get("budget", {})}
    return Config(root, settings, dsn, wb.get("exclude", []), wb.get("lease_s", 300),
                  wb.get("max_attempts", 2), wb.get("approval_ttl_h", 24), budget,
                  wb.get("min_call_interval_ms", 0), wb.get("nmap_path"), wb.get("testssl_path"),
                  wb.get("enrich_enabled", False), audit_config.load_intercept_rules(root),
                  wb.get("upstream_proxy"), wb.get("multi_step_tasks", True),
                  {k: wb[k] for k in _EXT_TOOL_KEYS if k in wb}, wb.get("agent_layout", "classic"),
                  wb.get("coverage_reviews_max", 2), wb.get("worker_findings", True), wb.get("hypotheses", True),
                  wb.get("workers", 1))


def validate_budget(budget: dict) -> dict:
    errs = schemas.validate(budget, BUDGET)
    if errs:
        raise ConfigError("예산 값이 잘못됨: " + "; ".join(errs))
    return budget
