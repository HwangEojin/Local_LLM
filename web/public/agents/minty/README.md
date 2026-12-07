# 민티 에이전트 캐릭터 에셋

웹 UI 에서 에이전트 상태를 보여 주는 픽셀 캐릭터. 기획·결정 경위는 `docs/UPGRADE_PLAN.md` 섹션 V.

## 구성

| 경로 | 내용 |
|---|---|
| `manifest.json` | 에이전트 → 상태 → 스프라이트 경로·표시 이름·대응 코드 상태(`source`) |
| `avatars/<agent>.png` | 정지 아바타 512×512 (투명 배경). `base.png` = 기본 캐릭터 |
| `sprites/<agent>_<state>.png` | 상태 애니메이션 가로 스트립: 512×512 프레임 16장(8192×512), 8fps, 2초 반복, 투명 배경 |

에이전트: coordinator, planner, explorer, worker, verifier, policy, evidence, reporter (상태 46개).

## 사용 예 (CSS)

```css
.minty {
  width: 128px; height: 128px;
  background: url(/agents/minty/sprites/worker_idle.png) 0 0 / 2048px 128px no-repeat;
  image-rendering: pixelated;
  animation: minty 2s steps(16) infinite;
}
@keyframes minty { to { background-position: -2048px 0; } }
@media (prefers-reduced-motion: reduce) { .minty { animation: none; } }
```

표시 크기는 512 의 약수(256·128·64)를 권장 — 그 밖의 크기는 픽셀 칸 폭이 고르지 않게 보일 수 있다.

## 원칙

- 애니메이션은 PostgreSQL 에 기록된 실제 상태가 바뀔 때만 전환한다(추측·LLM 출력만으로 전환하지 않음).
- `FINDING_CANDIDATE`(후보 발견)는 확정 취약점이 아니고, `DONE` 은 모든 영역 검증 완료가 아니다.
- 다시 만들 때는 `tools/minty/` 의 생성 스크립트를 쓴다(직접 편집하지 않음).
