"""참고 GIF 방식 무브셋: 부드러운 상하 부유 + 늦게 따라오는 손 + 밑단 모양 교체(원래↔삼각 톱니 A↔B).
에이전트별로 실제 구현에 필요한 상태만 생성한다. 16프레임 @ 8fps(2초 반복)."""
import sys, os, json, math, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import minty_engine as E
from PIL import Image, ImageDraw, ImageFont

OUT = os.environ.get('MINTY_OUT', os.path.join(HERE, 'out'))
N, FPS = 16, 8          # 2초 루프 (치맛자락 고정)
# 참고 GIF 일정: 잠깐 멈춤(원래 밑단) → 한 칸씩 오른쪽으로 흐름 → 원래로 → 다시 흐름
SLIDE = [0, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0, 1, 2, 3, 4, 5]
SLIDE_FAST = [0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7]

# 에이전트별 필요한 상태와 그 에이전트 기준 이름(현재 코드의 상태값에 대응)
AGENT_STATES = {
    'coordinator': [('IDLE', '대기'), ('PLANNING', '재계획 중'), ('DONE', '실행 완료'), ('FAILED', '실행 실패'), ('KILLED', '중지됨')],
    'planner':     [('IDLE', '대기'), ('PLANNING', '작업 제안 중'), ('DONE', '제안 완료'), ('FAILED', 'LLM 오류'), ('KILLED', '중지됨')],
    'explorer':    [('IDLE', '대기'), ('PLANNING', '관찰 분석 중'), ('FINDING_CANDIDATE', '후보 발견'), ('DONE', '분석 완료'), ('FAILED', '분석 실패'), ('KILLED', '중지됨')],
    'worker':      [('IDLE', '대기'), ('TOOL_CALL', '도구 실행 중'), ('AWAITING_APPROVAL', '승인 대기'), ('POLICY_BLOCKED', '정책 차단'),
                    ('RETRY', '재시도'), ('DONE', '작업 성공'), ('FAILED', '작업 실패'), ('KILLED', '중지됨')],
    'verifier':    [('IDLE', '대기'), ('PLANNING', '교차 검증 중'), ('AWAITING_APPROVAL', '사람 검토 대기'), ('DONE', '판정 기록'), ('FAILED', '검증 오류'), ('KILLED', '중지됨')],
    'policy':      [('IDLE', '대기'), ('DONE', '허용'), ('AWAITING_APPROVAL', '승인 필요'), ('POLICY_BLOCKED', '거부'), ('KILLED', '중지됨')],
    'evidence':    [('IDLE', '대기'), ('TOOL_CALL', '증거 저장 중'), ('DONE', '저장·해시 완료'), ('FAILED', '무결성 불일치'), ('KILLED', '중지됨')],
    'reporter':    [('IDLE', '대기'), ('PLANNING', '초안 작성 중'), ('AWAITING_APPROVAL', '검토 대기'), ('DONE', '초안 생성'), ('FAILED', '생성 실패'), ('KILLED', '중지됨')],
}


M = 16                  # 표정·몸 움직임 주기(프레임)


def bob(f, amp=32):
    return int(round(amp / 2 * (1 - math.cos(2 * math.pi * f / M))))


def lag(f, amp=12):
    return -int(round(amp * math.sin(2 * math.pi * (f - 2) / M)))


def hem(F, speed=1):
    """치맛자락: 원래 밑단 픽셀을 루프 전체(N프레임) 동안 띠 폭(E.HEM_W px)만큼 speed 바퀴 오른쪽으로 — 마지막 프레임 다음이 첫 프레임과 그대로 이어진다."""
    return int(round(F * 2 * E.HEM_TW * speed / N)) % E.HEM_TW      # 4초에 한 묶음 2개(= 프레임당 약 1칸)


def script(state, agent, F):
    f = F % M
    p = dict(f=f, slide=None, hand=lag(f), body=(0, bob(f)))       # 치맛자락 움직임 없음(원래 밑단 고정)
    if state == 'IDLE':
        p.update(pupil='R' if f < 8 else 'C', expr='blink' if f == 12 else 'half', fx=[('zzz',)])
    elif state == 'PLANNING':
        p.update(pupil='UL' if f < 8 else 'U', expr='blink' if f == 10 else None,
                 tool=(0, -1 if f % 8 in (4, 5) else 0), fx=[('bubble', 'dots')])
    elif state == 'TOOL_CALL':
        p.update(pupil='R', body=(0, bob(f, 20) - (f % 2) * 6),
                 tool=(0, [0, -1][(f // 2) % 2]), fx=[('bubble', 'spinner')])
    elif state == 'FINDING_CANDIDATE':
        jump = [0, 0, -24, -44, -52, -44, -24, 0] + [0] * 8
        p.update(pupil='C', body=(0, bob(f) + jump[f]), fx=[('bubble', 'excl')] if f >= 2 else [])
    elif state == 'AWAITING_APPROVAL':          # 정면을 가만히 응시: 시선 고정, 깜빡임 없음, 움직임 최소
        p.update(pupil='C', body=(0, bob(f, 16)), hand=lag(f, 4), fx=[('bubble', 'quest')])
    elif state == 'POLICY_BLOCKED':
        shake = [0, -20, 20, -20, 20, -10, 10] + [0] * 9
        p.update(pupil='C', expr='angry' if agent == 'policy' else 'sad', body=(shake[f], bob(f, 16)),
                 fx=[('bubble', 'noentry')])
    elif state == 'RETRY':
        p.update(pupil='D', expr='sad', tool=(0, 1 if f % 8 >= 6 else 0), fx=[('bubble', 'refresh')])
    elif state == 'DONE':                       # 기본 표정 유지
        hop = [0, -24, -44, -24, 0, 0, 0, 0][f % 8]
        p.update(pupil='R', body=(0, bob(f, 16) + hop), tool=(0, -1 if f % 8 in (1, 2, 3) else 0),
                 fx=[('bubble', 'check')])
    elif state == 'FAILED':
        p.update(pupil='D', expr='sad', body=(0, 24 + bob(f, 12)), hand=lag(f, 6), fx=[('bubble', 'fail')])
    elif state == 'KILLED':
        p = dict(f=f, expr='x', gray=True, body=(0, 20), fx=[('power',)], slide=None, hand=0)   # 정지
    return p


def frames(agent, state):
    return [E.pose(agent, **script(state, agent, f)).astype(np.uint8)[::2, ::2] for f in range(N)]


if __name__ == '__main__':
    os.makedirs(f'{OUT}/sprites', exist_ok=True); os.makedirs(f'{OUT}/sheets', exist_ok=True)
    font = ImageFont.truetype(os.environ.get('MINTY_FONT_BOLD', '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc'), 30)
    font_s = ImageFont.truetype(os.environ.get('MINTY_FONT', '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc'), 20)
    only = sys.argv[1:] or list(AGENT_STATES)
    manifest = {'frame_size': 512, 'frames': N, 'fps': FPS, 'loop': True, 'agents': {}}
    for agent in only:
        sts = AGENT_STATES[agent]
        T, LB, C = 512, 56, 4
        R = (len(sts) + C - 1) // C
        sheet = [Image.new('RGBA', (C * T, R * (T + LB)), (33, 37, 44, 255)) for _ in range(N)]
        manifest['agents'][agent] = {}
        for si, (st, ko) in enumerate(sts):
            fr = frames(agent, st)
            strip = Image.new('RGBA', (T * N, T), (0, 0, 0, 0))
            for i, a in enumerate(fr):
                strip.paste(Image.fromarray(a, 'RGBA'), (i * T, 0))
            path = f'sprites/{agent}_{st.lower()}.png'
            strip.save(f'{OUT}/{path}', optimize=True)
            manifest['agents'][agent][st] = {'sprite': path, 'label': ko}
            col, row = si % C, si // C
            for i, a in enumerate(fr):
                sheet[i].alpha_composite(Image.fromarray(a, 'RGBA'), (col * T, row * (T + LB)))
                d = ImageDraw.Draw(sheet[i])
                d.text((col * T + 24, row * (T + LB) + T + 6), ko, font=font, fill=(240, 240, 240))
                d.text((col * T + 24 + font.getlength(ko) + 12, row * (T + LB) + T + 15), st, font=font_s, fill=(150, 156, 166))
        sheet[0].save(f'{OUT}/sheets/minty-{agent}-moveset.png', save_all=True, append_images=sheet[1:],
                      duration=1000 // FPS, loop=0, optimize=True)
        print(agent, len(sts), 'done', flush=True)
    if not sys.argv[1:]:
        json.dump(manifest, open(f'{OUT}/manifest.json', 'w'), ensure_ascii=False, indent=1)
