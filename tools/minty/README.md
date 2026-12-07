# 민티 에셋 생성 스크립트

`web/public/agents/minty/` 의 스프라이트·아바타를 만드는 스크립트. 웹 UI 런타임과는 무관하다(빌드 산출물만 커밋).

| 파일 | 역할 |
|---|---|
| `assets/minty-pixel-transparent.png` | 기본 캐릭터 원본(1024×1024, 배경 투명) |
| `assets/eyeL.npy`, `assets/eyeR.npy` | 흰자 영역 마스크(눈동자 이동·표정용) |
| `assets/flashlight_layer.png` | Explorer 손전등 레이어 |
| `minty_parts.py` | 색 변경·모자·도구·주먹·안경 등 부품과 에이전트 정의 |
| `minty_engine.py` | 포즈 1장 생성(눈동자·표정·말풍선·몸/손 이동). 회전·확대 없이 정수 픽셀 이동과 칸 단위 교체만 사용 |
| `gen_moveset.py` | 에이전트별 상태 스크립트(16프레임) → 스프라이트·미리보기 시트 |

## 실행

```bash
pip install numpy pillow scipy
cd tools/minty
MINTY_OUT=/tmp/minty python3 gen_moveset.py worker     # 에이전트 지정, 생략 시 전체
cp /tmp/minty/sprites/*.png ../../web/public/agents/minty/sprites/
```

`MINTY_FONT`, `MINTY_FONT_BOLD` 로 미리보기 시트 라벨 글꼴(한글 지원) 경로를 바꿀 수 있다. 출력 `out/` 은 커밋하지 않는다.
2026-12-07 기준 저장소 사본으로 worker 8개 상태를 다시 생성해 커밋된 스프라이트와 픽셀 단위로 같음을 확인했다.

`minty_engine.py` 에는 시안 과정에서 쓰다 만 함수(밑단 흔들기·물방울 등)가 남아 있으나 현재 상태 스크립트에서는 호출하지 않는다.
