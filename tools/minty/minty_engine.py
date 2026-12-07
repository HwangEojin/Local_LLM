"""민티 에이전트 무브셋 엔진 — 기본 픽셀을 변형(회전·확대·늘이기) 없이 칸 단위 이동·교체만으로 프레임을 만든다."""
import sys, numpy as np
import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))
ASSETS = _os.path.join(HERE, 'assets')
sys.path.insert(0, HERE)
import minty_parts as G
from PIL import Image

SRC = G.src
EYE_L = np.load(_os.path.join(ASSETS, 'eyeL.npy')); EYE_R = np.load(_os.path.join(ASSETS, 'eyeR.npy'))
EYES = ((EYE_L, (443, 525, 392, 476)), (EYE_R, (660, 742, 392, 476)))
from scipy import ndimage as _ndi
EYE_D = tuple(_ndi.binary_dilation(E, iterations=6) for E in (EYE_L, EYE_R))   # 흰자 + 가장자리 중간색 띠
MINT_BASE = np.array([140, 210, 194.])
WHITE = np.array([246, 255, 254.])
INK = np.array(G.INK, float)
FLASH = np.asarray(Image.open(_os.path.join(ASSETS, 'flashlight_layer.png'))).astype(float)

AG = {a[0]: a for a in G.AGENTS}


def _put_clipped(img, grid, c0, r0, rows):
    """G.put 과 같되 이미지 밖 칸은 버린다(음수 인덱스로 반대편에 그려지는 것 방지)."""
    y0, py = grid
    H, Wd = img.shape[:2]
    for r, line in enumerate(rows):
        for c, ch in enumerate(line):
            if ch in '. ':
                continue
            xa = int(round(G.GX + (c0 + c) * G.GPX)); xb = int(round(G.GX + (c0 + c + 1) * G.GPX))
            ya = int(round(y0 + (r0 + r) * py)); yb = int(round(y0 + (r0 + r + 1) * py))
            xa, xb, ya, yb = max(xa, 0), min(xb, Wd), max(ya, 0), min(yb, H)
            if xa >= xb or ya >= yb:
                continue
            if ch == 'l':
                G.put(img, grid, c0 + c, r0 + r, ['l']) if ya > 0 else None
                continue
            img[ya:yb, xa:xb, :3] = G.PAL[ch]; img[ya:yb, xa:xb, 3] = 255


G.put = _put_clipped
# 현재 캔버스 기준 디자인
TOOL = {'coordinator': None, 'planner': 'paperR', 'explorer': 'FLASH', 'worker': 'wrench',
        'verifier': 'magbig', 'policy': None, 'evidence': 'camera2', 'reporter': 'pencil'}

PUPIL = {'R': (0, 0), 'C': (-2, 0), 'L': (-3, -1), 'U': (-2, -2), 'UL': (-3, -2), 'D': (-2, 1), 'DR': (-1, 1)}


def sad_brows(img):
    """슬픈 눈썹(20px 칸): 바깥 2칸은 낮게, 안쪽(코 쪽) 2칸은 한 칸 위 — 얼굴 중심선(x≈551) 기준 좌우 대칭."""
    cells_L = [(384, 270), (404, 270), (424, 270), (444, 250), (464, 250)]   # (x, y) 왼쪽 눈썹: 바깥 3칸 낮게 → 안쪽 2칸 높게
    for x, y in cells_L:
        for xx in (x, 1102 - x - 20):                                 # 대칭: x' = 2*551 - x - 20
            img[y:y + 20, xx:xx + 20, :3] = INK; img[y:y + 20, xx:xx + 20, 3] = 255


def eyes_pupil(img, pos):
    dx, dy = PUPIL[pos]
    for (E, (x0, x1, y0, y1)), Ed in zip(EYES, EYE_D):
        blk = SRC[y0:y1, x0:x1].copy()
        img[Ed & ~E, :3] = MINT_BASE           # 가장자리 중간색 띠는 몸통색(재채색 대상)으로
        img[E, :3] = WHITE; img[E, 3] = 255
        X0, Y0 = x0 + dx * 20, y0 + dy * 20
        sub = E[Y0:Y0 + (y1 - y0), X0:X0 + (x1 - x0)]
        reg = img[Y0:Y0 + (y1 - y0), X0:X0 + (x1 - x0)]
        reg[sub] = blk[sub]


def lid(img, body_rgb, kind):
    """표정 — 흰자 영역(E) 안에서만 칠한다(바깥 몸 픽셀은 손대지 않음)."""
    Y = np.arange(img.shape[0])[:, None]; Xc = np.arange(img.shape[1])[None, :]
    for (E, (x0, x1, y0, y1)), Ed in zip(EYES, EYE_D):
        ex0 = np.nonzero(E.any(0))[0].min(); ex1 = np.nonzero(E.any(0))[0].max() + 1
        ey0 = np.nonzero(E.any(1))[0].min(); ey1 = np.nonzero(E.any(1))[0].max() + 1
        img[Ed & ~E, :3] = body_rgb
        if kind == 'blink':
            img[E, :3] = body_rgb
            img[E & (Y >= ey1 - 80) & (Y < ey1 - 62), :3] = INK
        elif kind == 'half':
            img[E & (Y < ey0 + 100), :3] = body_rgb
            img[E & (Y >= ey0 + 100) & (Y < ey0 + 118), :3] = INK
        elif kind == 'happy':                       # ^ 모양 눈웃음
            img[E, :3] = body_rgb
            cx = (ex0 + ex1) // 2 - 10; cy = (ey0 + ey1) // 2 - 10
            for i, (cdx, cdy) in enumerate(((-2, 1), (-1, 0), (0, -1), (1, 0), (2, 1))):
                xa, ya = cx + cdx * 20, cy + cdy * 20
                img[ya:ya + 20, xa:xa + 20, :3] = INK; img[ya:ya + 20, xa:xa + 20, 3] = 255
        elif kind == 'x':                           # 기절한 X 눈
            img[E, :3] = WHITE
            cx = (ex0 + ex1) // 2 - 10; cy = (ey0 + ey1) // 2 - 10
            for k in range(-2, 3):
                for sx in (k, -k):
                    xa, ya = cx + sx * 20, cy + k * 20
                    img[ya:ya + 20, xa:xa + 20, :3] = INK
        elif kind in ('droop', 'droopbrow'):        # 바깥쪽만 살짝 처진 눈꺼풀(안쪽 2/3 평평)
            inner_right = (x0 < 600)
            n = int(np.ceil((ex1 - ex0) / 20))
            for i in range(n):
                xs = ex0 + i * 20
                t = (n - 1 - i) if inner_right else i            # 0 = 안쪽, n-1 = 바깥쪽
                yb = ey0 + 50 + (20 if t >= n - 3 else 0) + (20 if t >= n - 1 else 0)
                band = (Xc >= xs) & (Xc < xs + 20)
                img[E & band & (Y < yb), :3] = body_rgb
                img[E & band & (Y >= yb) & (Y < yb + 14), :3] = INK
        elif kind in ('angry', 'sad'):
            inner_right = (x0 < 600)               # 왼쪽 눈은 코 쪽이 오른쪽
            n = int(np.ceil((ex1 - ex0) / 20))
            for i in range(n):
                xs = ex0 + i * 20
                k = i if inner_right else n - 1 - i
                if kind == 'sad':
                    k = n - 1 - k
                yb = ey0 + 59 + (k // 2) * 20
                band = (Xc >= xs) & (Xc < xs + 20)
                img[E & band & (Y < yb), :3] = body_rgb
                img[E & band & (Y >= yb) & (Y < yb + 18), :3] = INK


# ── 말풍선·효과 스프라이트 (머리 격자 기준) ──
def _px_icon(img, f, kind):
    """말풍선 안(중심 x228, y134) 10px 격자 아이콘. 각 프레임 각도로 새로 그려서 회전한다."""
    import math
    cx, cy, S = 228, 134, 10
    N = 13
    fill = np.zeros((N, N), int)       # 0 빈칸, 1 본체, 2 구멍/하이라이트
    for j in range(N):
        for i in range(N):
            x = (i - N // 2) * S; y = (j - N // 2) * S
            r = math.hypot(x, y); th = math.atan2(y, x)
            if kind == 'gear':
                phi = f * 2 * (2 * math.pi / 8) / 16
                tooth = math.cos(8 * (th - phi)) > 0.25
                ro = 56 if tooth else 42
                if 18 < r <= ro:
                    fill[j, i] = 1
            elif kind == 'refresh':
                phi = -f * 2 * math.pi / 16
                a = (th - phi) % (2 * math.pi)
                if 26 <= r <= 46 and a < math.radians(285):
                    fill[j, i] = 1
                # 화살촉: 호 끝(285°)에서 진행 방향으로 삼각형
                ea = phi + math.radians(285)
                ex, ey = 36 * math.cos(ea), 36 * math.sin(ea)
                tx, ty = -math.sin(ea), math.cos(ea)          # 진행 방향
                nx, ny = math.cos(ea), math.sin(ea)           # 바깥 방향
                u = (x - ex) * tx + (y - ey) * ty; v = (x - ex) * nx + (y - ey) * ny
                if -4 <= u <= 22 and abs(v) <= 22 - u:
                    fill[j, i] = 1
            elif kind == 'noentry':
                if 36 <= r <= 54:
                    fill[j, i] = 1
                if r < 40 and abs((x + y) / math.sqrt(2)) <= 8:
                    fill[j, i] = 1
    if kind == 'spinner':                        # 로딩 점 8개: 진한 점이 시계방향으로 돌고 뒤로 옅어지는 꼬리
        shades = [(36, 42, 52), (78, 86, 100), (124, 132, 146), (168, 174, 184)]
        h = f % 8
        for j in range(8):
            a = j * math.pi / 4 - math.pi / 2
            px = int(round(cx + 46 * math.cos(a))); py = int(round(cy + 46 * math.sin(a)))
            d = (h - j) % 8
            c = shades[min(d, 3)]
            img[py - 11:py + 11, px - 11:px + 11, :3] = c; img[py - 11:py + 11, px - 11:px + 11, 3] = 255
        return
    col = {'gear': (110, 118, 130), 'refresh': (52, 120, 210), 'noentry': (222, 52, 52)}[kind]
    from scipy import ndimage as ndi
    m = fill > 0
    ring = ndi.binary_dilation(m) & ~m if kind == 'gear' else np.zeros_like(m)
    for j in range(N):
        for i in range(N):
            xa = cx + (i - N // 2) * S - S // 2; ya = cy + (j - N // 2) * S - S // 2
            if m[j, i]:
                img[ya:ya + S, xa:xa + S, :3] = col; img[ya:ya + S, xa:xa + S, 3] = 255
            elif ring[j, i]:
                img[ya:ya + S, xa:xa + S, :3] = INK; img[ya:ya + S, xa:xa + S, 3] = 255


def bubble(img, icon, f, think=False):
    rows = [
        "..KKKKKKKKK..",
        ".KwwwwwwwwwK.",
        "KwwwwwwwwwwwK",
        "KwwwwwwwwwwwK",
        "KwwwwwwwwwwwK",
        "KwwwwwwwwwwwK",
        "KwwwwwwwwwwwK",
        ".KwwwwwwwwwK.",
        "..KKKKKKKwKK.",
        "........KwK..",
        ".........KK..",
    ]
    if think:
        rows[8] = "..KKKKKKKKK.."
        rows[9] = ".........KK.."
        rows[10] = "..........KK."
    c0, r0 = -16, -6
    G.put(img, G.HEAD, c0, r0, rows)
    if icon in ('gear', 'refresh', 'noentry', 'spinner'):
        _px_icon(img, f, icon)
    else:
        G.put(img, G.HEAD, c0 + 3, r0 + 2, ICONS[icon](f))


def _dots(f):
    n = (f // 3) % 4
    s = ['.......', '.......']
    line = ''.join('B' if (i % 2 == 0 and i // 2 < n) else '.' for i in range(7))
    return ['.......', '.......', line, '.......', '.......']


def _excl_orange(f):
    return ['...A...', '...A...', '...A...', '.......', '...A...']


def _excl(f):
    return ['...O...', '..KOK..', '..KOK..', '..KOK..', '...K...'][:3] + ['.......', '...O...'] if False else \
           ['...R...', '...R...', '...R...', '.......', '...R...']


def _quest(f):
    return ['..BBB..', '.B...B.', '....B..', '...B...', '.......'] if f % 8 < 7 else ['..BBB..', '.B...B.', '....B..', '...B...', '.......']


def _quest2(f):
    return ['..BBB..', '.....B.', '...BB..', '.......', '...B...']


def _gear(f):
    a = ['..g.g..', '.ggggg.', '.gg.gg.', '.ggggg.', '..g.g..']
    b = ['.g...g.', '..ggg..', '.gg.gg.', '..ggg..', '.g...g.']
    return a if (f // 2) % 2 == 0 else b


def _cross(f):
    return ['.R...R.', '..R.R..', '...R...', '..R.R..', '.R...R.']


def _check(f):
    return ['......V', '.....V.', 'V...V..', '.V.V...', '..V....']


def _retry(f):
    head = f % 4 < 2
    return ['..BBB..',
            '.B...B.',
            'B.....B',
            'B...BBB' if head else 'B....BB',
            '.B...B.' if head else '.B...B.']


def _retry_old(f):
    base = np.array([list('.BBB.'), list('B...B'), list('B..BBB'[:5]), list('B...B'), list('.BBB.')])
    arr = np.array([list(' BBB '), list('B   B'), list('B  B '), list('B   B'), list(' B   ')])
    g = np.array([list('.BBB.'), list('B....'), list('B..BB'), list('B...B'), list('.BBB.')])
    g = np.rot90(g, -((f // 2) % 4))
    return ['.' + ''.join(r) + '.' for r in g]


ICONS = {'dots': _dots, 'excl': _excl_orange, 'fail': _cross, 'quest': _quest2, 'gear': _gear, 'cross': _cross,
         'check': _check, 'retry': _retry}


def zzz(img, f):
    """잠: 흰 Z 세 개가 작은 것부터 차례로 나타나며 대각선 위로 올라간다."""
    Z4 = ['wwww', '..w.', '.w..', 'wwww']
    Z5 = ['wwwww', '...w.', '..w..', '.w...', 'wwwww']
    n = (f // 4) % 4                       # 0..3: 보이는 개수
    spots = ((-9, 2, Z4), (-13, -3, Z4), (-18, -8, Z5))
    for i, (c, r, z) in enumerate(spots):
        if i < n:
            G.put(img, G.HEAD, c, r, z)


def sparkles(img, f):
    pts = ((-14, -4), (-9, -7), (-17, 2), (22, -6))
    for i, (c, r) in enumerate(pts):
        if (f // 2 + i) % 3 == 0:
            continue
        big = (f // 2 + i) % 3 == 1
        spr = ['.O.', 'OhO', '.O.'] if big else ['.', 'h']
        G.put(img, G.HEAD, c, r, spr if big else ['h'])


def sweat(img, f):
    r = -1 + (f % 8) // 2
    G.put(img, G.HEAD, -9, r, ['.C.', 'CwC', 'CCC'])


def power_icon(img):
    G.put(img, G.HEAD, -15, -5, ['..G..', 'G.G.G', 'G.G.G', 'G...G', '.GGG.'])


HEM_Y0, HEM_X0, HEM_X1 = 700, 236, 787        # 밑단 영역(몸 안쪽 열 28칸), 바깥선 x 217-236 / 787-806


def hem_shape(img, kind, body_rgb):
    """참고 GIF 방식 치맛자락: 원래 밑단 ↔ 계단형 삼각 톱니(A, 반 주기 어긋난 B)로 모양 자체를 교체한다.
    톱니 끝(840)과 골(760~780) 높이는 원래 밑단과 같게 맞춘다."""
    if kind == 'orig':
        return
    p = 0 if kind == 'A' else 4
    cw = (HEM_X1 - HEM_X0) / 28.0
    depth = lambda c: 2 + (4 - abs((c + p) % 8 - 4))   # 2..6 행: 1칸에 1행씩 내려가는 계단 피라미드
    img[HEM_Y0:900, 190:830] = 0
    for i in range(-1, 29):                         # -1, 28 = 좌우 바깥선 열
        xa = int(round(HEM_X0 + i * cw)); xb = int(round(HEM_X0 + (i + 1) * cw))
        d = depth(i)
        if i in (-1, 28):
            d0 = depth(0 if i < 0 else 27)
            img[HEM_Y0:HEM_Y0 + (d0 + 1) * 20, xa:xb, :3] = INK; img[HEM_Y0:HEM_Y0 + (d0 + 1) * 20, xa:xb, 3] = 255
            continue
        img[HEM_Y0:HEM_Y0 + d * 20, xa:xb, :3] = body_rgb; img[HEM_Y0:HEM_Y0 + d * 20, xa:xb, 3] = 255
        img[HEM_Y0 + d * 20:HEM_Y0 + (d + 1) * 20, xa:xb, :3] = INK; img[HEM_Y0 + d * 20:HEM_Y0 + (d + 1) * 20, xa:xb, 3] = 255
        # 계단 옆면 바깥선: 이웃 열보다 깊으면 그 차이만큼 옆에 선
    for i in range(0, 28):
        xa = int(round(HEM_X0 + i * cw)); xb = int(round(HEM_X0 + (i + 1) * cw))
        d = depth(i)
        for j in (i - 1, i + 1):
            if 0 <= j < 28:
                dj = depth(j)
                if d > dj:                           # 이웃 열이 얕으면 이 열의 옆면(이웃 열 위치)에 선
                    xa2 = int(round(HEM_X0 + j * cw)); xb2 = int(round(HEM_X0 + (j + 1) * cw))
                    img[HEM_Y0 + (dj + 1) * 20:HEM_Y0 + (d + 1) * 20, xa2:xb2, :3] = INK
                    img[HEM_Y0 + (dj + 1) * 20:HEM_Y0 + (d + 1) * 20, xa2:xb2, 3] = 255


HEM_PERIOD = [6, 7, 6, 4, 3, 2, 3, 4, 6, 7, 7, 6, 6, 4, 1, 4, 6, 7, 7, 6, 4, 3, 2, 3, 4, 6, 7, 6]   # 원래 밑단에서 측정한 28칸 깊이(양 끝 6=6 이라 순환 이음매 없음)      # 원래 밑단에서 측정한 열별 바닥 깊이(외곽선 포함, 20px 행)를 7칸 주기로 정리 — 28칸에 정확히 4번


def hem_travel(img, k, body_rgb):
    """참고 GIF 방식 치맛자락: 계단형 다리 4개가 오른쪽으로 k칸 흘러간 모양을 그린다(칸 단위, 이음매 없음)."""
    cw = (HEM_X1 - HEM_X0) / 28.0
    B = lambda i: HEM_PERIOD[(i - k) % 28]
    img[HEM_Y0:900, 190:830] = 0
    X = lambda i: (int(round(HEM_X0 + i * cw)), int(round(HEM_X0 + (i + 1) * cw)))
    for i in range(28):
        xa, xb = X(i); b = B(i)
        img[HEM_Y0:HEM_Y0 + (b - 1) * 20, xa:xb, :3] = body_rgb; img[HEM_Y0:HEM_Y0 + (b - 1) * 20, xa:xb, 3] = 255
        img[HEM_Y0 + (b - 1) * 20:HEM_Y0 + b * 20, xa:xb, :3] = INK; img[HEM_Y0 + (b - 1) * 20:HEM_Y0 + b * 20, xa:xb, 3] = 255
        for j in (i - 1, i + 1):                       # 계단 옆면 외곽선
            if 0 <= j < 28 and B(j) < b:
                xa2, xb2 = X(j)
                img[HEM_Y0 + B(j) * 20:HEM_Y0 + b * 20, xa2:xb2, :3] = INK
                img[HEM_Y0 + B(j) * 20:HEM_Y0 + b * 20, xa2:xb2, 3] = 255
    for wx0, wx1, b in ((217, 236, B(0)), (787, 806, B(27))):     # 양쪽 벽은 옆 다리 깊이까지
        img[HEM_Y0:HEM_Y0 + b * 20, wx0:wx1, :3] = INK; img[HEM_Y0:HEM_Y0 + b * 20, wx0:wx1, 3] = 255


def hem_roll(img, k, body_rgb):
    """참고 GIF 방식: 원래 밑단 픽셀(y 700~880)을 그대로 오른쪽으로 k칸 순환 이동.
    - 이동 전 몸통색/외곽선/투명 3값으로 정리(중간색 세로줄 방지)
    - 오른쪽 벽 1칸을 띠에 포함해 29칸 주기로 순환(가장자리 다리의 외곽선이 함께 이동)
    - 양쪽 벽은 옆 열 깊이까지만 다시 닫는다."""
    if not k:
        return
    ya, yb, xa, xb = 700, 880, 236, 806
    band = img[ya:yb, xa:xb].copy()
    alpha = band[..., 3] > 0
    dark = band[..., :3].max(-1) < 60
    q = np.zeros_like(band)
    q[alpha & ~dark, :3] = body_rgb; q[alpha & ~dark, 3] = 255
    q[alpha & dark, :3] = INK;       q[alpha & dark, 3] = 255
    cw = (xb - xa) / 29.0
    q = np.roll(q, int(round(k * cw)) % (xb - xa), axis=1)
    img[ya:yb, xa:xb] = q
    for wx0, wx1, nx in ((217, 236, 238), (787, 806, 785)):
        rows = np.nonzero(img[ya:yb, nx, 3] > 0)[0]
        img[ya:yb, wx0:wx1, 3] = 0
        if len(rows):
            img[ya:ya + rows.max() + 1, wx0:wx1, :3] = INK; img[ya:ya + rows.max() + 1, wx0:wx1, 3] = 255


HEM_BAND = (238, 787)        # 중간색 열(236-237, 787)은 벽 쪽(고정)으로 둔다
HEM_W = HEM_BAND[1] - HEM_BAND[0]


def hem_pixel_slide(img, shift):
    """원래 밑단 픽셀을 색 변경 없이 그대로 오른쪽으로 shift(px) 순환 이동. 몸 외곽 벽은 고정하고
    아래 끝만 바로 옆 열의 깊이에 맞춘다(벽이 지나가는 다리의 외곽선 역할)."""
    shift = int(shift) % HEM_W
    if shift == 0:
        return
    ya, yb = 700, 880
    xa, xb = HEM_BAND
    img[ya:yb, xa:xb] = np.roll(img[ya:yb, xa:xb].copy(), shift, axis=1)
    for wx0, wx1, nx in ((217, xa, xa), (xb, 806, xb - 1)):
        rows = np.nonzero(img[ya:yb, nx, 3] > 0)[0]
        bottom = rows.max() + 1 if len(rows) else 0
        wall = img[ya:yb, wx0:wx1]
        keep = np.arange(yb - ya)[:, None] < bottom
        miss = keep & (wall[..., 3] == 0)                 # 옆 다리가 벽보다 깊으면 벽선을 그 깊이까지 연장
        wall[miss, :3] = INK; wall[miss, 3] = 255
        wall[~keep.repeat(wx1 - wx0, 1)] = 0


HEM_TILE = (249, 563)        # 원래 밑단에서 [다리·뾰족한 산·다리·뭉툭한 산] 한 묶음. 양 끝 열 픽셀이 같아 이어 붙여도 이음매 없음
HEM_TW = HEM_TILE[1] - HEM_TILE[0]


def hem_tile_slide(img, shift):
    """치맛자락: 원래 밑단의 한 묶음(뾰족한 산 + 뭉툭한 산)을 픽셀 그대로 반복해 띠를 만들고 오른쪽으로 shift(px) 흘린다.
    shift=0 에서도 반복 띠를 쓴다(두 산이 번갈아 보이도록). 몸 외곽 벽은 고정, 아래 끝만 옆 열 깊이에 맞춤."""
    ya, yb = 700, 880
    xa, xb = HEM_BAND
    tile = img[ya:yb, HEM_TILE[0]:HEM_TILE[1]].copy()
    j = np.arange(xb - xa)
    idx = (j - (HEM_TILE[0] - xa) - int(shift)) % HEM_TW
    img[ya:yb, xa:xb] = tile[:, idx]
    for wx0, wx1, nx in ((217, xa, xa), (xb, 806, xb - 1)):
        rows = np.nonzero(img[ya:yb, nx, 3] > 0)[0]
        bottom = rows.max() + 1 if len(rows) else 0
        wall = img[ya:yb, wx0:wx1]
        keep = np.arange(yb - ya)[:, None] < bottom
        miss = keep & (wall[..., 3] == 0)
        wall[miss, :3] = INK; wall[miss, 3] = 255
        wall[~keep.repeat(wx1 - wx0, 1)] = 0


def hem_slide(img, k):
    """참고 GIF 방식: 원래 밑단(y≥700)을 몸 안쪽 폭(x 236~787) 안에서 오른쪽으로 k칸 순환 이동.
    밑단 모양은 그대로(평행이동만), 양쪽 벽 외곽선은 바로 옆 열의 깊이까지만 이어서 닫는다."""
    if k == 0:
        return
    xa, xb, ya, yb = 236, 787, 700, 880
    band = img[ya:yb, xa:xb].copy()
    s = int(round(k * (xb - xa) / 28.0)) % (xb - xa)
    img[ya:yb, xa:xb] = np.roll(band, s, axis=1)
    for wx0, wx1, nx in ((217, 236, 236), (787, 806, 786)):
        col = img[ya:yb, nx, 3] > 0                    # 옆 열에 몸이 있는 행까지만 벽
        img[ya:yb, wx0:wx1, 3] = 0
        rows = np.nonzero(col)[0]
        if len(rows):
            img[ya:ya + rows.max() + 1, wx0:wx1, :3] = INK; img[ya:ya + rows.max() + 1, wx0:wx1, 3] = 255


def hem_sway(img, s):
    """치맛자락: 몸 아래쪽 밴드만 좌우로 계단식 이동(위 밴드 s/2, 아래 밴드 s). 외곽선 두께(1칸) 안에서 이동해 끊기지 않는다."""
    if s == 0:
        return
    out = img.copy()
    xa, xb = 190, 828
    for ya, yb, sh in ((742, 782, int(s / 2)), (782, 900, s)):
        band = img[ya:yb, xa:xb].copy()
        out[ya:yb, xa:xb] = 0
        if sh > 0:
            out[ya:yb, xa + sh:xb] = band[:, :xb - xa - sh]
        else:
            out[ya:yb, xa:xb + sh] = band[:, -sh:]
    img[:] = out


_al = SRC[..., 3] > 0
_mint = (SRC[..., 1] - SRC[..., 0] > 25) & (SRC[..., 2] - SRC[..., 0] > 15)
GLOVE_L = np.zeros(_al.shape, bool); GLOVE_L[486:700, 90:280] = (_al & ~_mint)[486:700, 90:280]
GLOVE_R = np.zeros(_al.shape, bool); GLOVE_R[486:700, 742:930] = (_al & ~_mint)[486:700, 742:930]


def move_glove(img, side, dy, ref, body_rgb):
    """도구 없는 장갑을 dy 만큼 위아래로(정수 px) — 뒤에 가려졌던 몸 윤곽은 그 캐릭터 몸통색으로 직선 복원."""
    if dy == 0:
        return
    M = GLOVE_L if side == 'L' else GLOVE_R
    layer = np.zeros_like(ref); layer[M] = ref[M]
    ya, yb = 486, 700
    if side == 'L':
        img[ya:yb, 236:280, :3] = body_rgb; img[ya:yb, 236:280, 3] = 255
        img[ya:yb, 217:236, :3] = INK; img[ya:yb, 217:236, 3] = 255
        img[ya:yb, :217, 3] = 0
    else:
        img[ya:yb, 742:787, :3] = body_rgb; img[ya:yb, 742:787, 3] = 255
        img[ya:yb, 787:806, :3] = INK; img[ya:yb, 787:806, 3] = 255
        img[ya:yb, 806:, 3] = 0
    L = shift(layer, 0, dy)
    m = L[..., 3] > 0
    img[m] = L[m]


def pose(agent, pupil='R', expr=None, hem=0, body=(0, 0), tool=(0, 0), fx=(), f=0, gray=False, hemk='orig', hand=0, slide=None):
    key, name, role, bodyc, eyec, hat, _t, acc = AG[agent]
    tname = TOOL[agent]
    img = SRC.copy()
    eyes_pupil(img, pupil)
    if tname:
        G.clear_glove(img, 'R')
    mb, me = G.masks(img)
    G.recolor(img, G.MINT, bodyc, mb); G.recolor(img, G.BLUE, eyec, me)
    body_rgb = np.median(img[560:600, 420:600, :3].reshape(-1, 3), 0)
    hem_shape(img, hemk, body_rgb)
    if slide is not None:
        hem_tile_slide(img, slide)
    ref = img.copy()
    move_glove(img, 'L', hand, ref, body_rgb)
    if not tname:
        move_glove(img, 'R', hand, ref, body_rgb)
    if agent == 'policy' and expr in (None, 'angry'):
        lid(img, body_rgb, 'angry')
    elif expr:
        lid(img, body_rgb, 'droop' if expr == 'droopbrow' else expr)
    if expr in ('brow', 'droopbrow'):
        sad_brows(img)
    if agent == 'planner':
        G.glasses(img)
    if tname == 'FLASH':
        L = shift(FLASH, int(round(tool[0] * 19.6)), int(round(tool[1] * 19.4)))
        m = L[..., 3] > 0
        img[m] = L[m]
        G.put(img, G.HAND, 19 + tool[0], 0 + tool[1], G.FIST_R)
    elif tname:
        tool = (tool[0], tool[1] + hand / 19.4)
        s, c0, r0, rows = G.TOOLS[tname]
        G.put(img, G.HAND, c0 + tool[0], r0 + tool[1], rows)
        G.put(img, G.HAND, 19 + tool[0], 0 + tool[1], G.FIST_R)
    if hat:
        G.put(img, G.HEAD, *HAT_OF(agent))
    for e in fx:
        if e[0] == 'bubble':
            bubble(img, e[1], f, think=(e[1] == 'dots'))
        elif e[0] == 'zzz':
            zzz(img, f)
        elif e[0] == 'sparkles':
            sparkles(img, f)
        elif e[0] == 'sweat':
            sweat(img, f)
        elif e[0] == 'power':
            power_icon(img)
    hem_sway(img, hem)
    if gray:
        lum = img[..., :3] @ np.array([.3, .59, .11])
        img[..., :3] = (lum * 0.85)[..., None]
    if body != (0, 0):
        img = shift(img, body[0], body[1])
    return img


def shift(a, dx, dy):
    """정수 픽셀 평행이동(빈 곳은 투명). 회전·확대 없음."""
    out = np.zeros_like(a)
    H, W = a.shape[:2]
    ys, yd = (slice(0, H - dy), slice(dy, H)) if dy >= 0 else (slice(-dy, H), slice(0, H + dy))
    xs, xd = (slice(0, W - dx), slice(dx, W)) if dx >= 0 else (slice(-dx, W), slice(0, W + dx))
    out[yd, xd] = a[ys, xs]
    return out


def HAT_OF(agent):
    return G.HATS[AG[agent][5]]
