"""민티 에이전트 바리에이션 v2 — 원본 투명 PNG 위에 색 변경 + 모자/도구/소품 도트를 얹는다."""
import numpy as np, json, os
import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))
ASSETS = _os.path.join(HERE, 'assets')
from PIL import Image

BASE = os.path.join(ASSETS, 'minty-pixel-transparent.png')
OUT = os.path.join(HERE, 'out', 'avatars_v9')
src = np.asarray(Image.open(BASE)).astype(float)

MINT = np.array([140, 210, 194.]); BLUE = np.array([58, 94, 178.]); INK = (6, 6, 8)
GX, GPX = 414.0, 19.6                 # 공통 가로 격자
HEAD = (164.0, 20.0)                  # 머리 격자 (y0, pitch)
HAND = (492.0, 19.4)                  # 손·도구 격자

PAL = {
    'K': INK, 'W': (246, 254, 253), 'q': (206, 216, 222), 'w': (255, 255, 255),
    'G': (178, 186, 196), 'g': (120, 128, 140), 's': (226, 232, 238),
    'Y': (250, 204, 52), 'y': (206, 150, 20), 'h': (255, 238, 150),
    'N': (34, 48, 96), 'n': (22, 30, 62), 'O': (240, 186, 40),
    'R': (226, 52, 52), 'Z': (150, 44, 56), 'z': (100, 26, 36), 'V': (70, 168, 96), 'v': (196, 150, 96), 'x': (150, 108, 64), 'r': (160, 28, 34), 'e': (250, 110, 100), 'P': (140, 92, 50), 'T': (230, 190, 130), 't': (176, 128, 74),
    'B': (54, 56, 66), 'b': (88, 92, 104), 'C': (150, 214, 244), 'c': (96, 160, 214),
    'L': (255, 246, 170), 'H': (150, 106, 66), 'j': (98, 66, 40),
    'F': (92, 70, 58), 'f': (44, 34, 30), 'k': (120, 126, 138),
    'A': (236, 108, 40), 'a': (176, 70, 20), 'M': (88, 96, 70), 'm': (58, 64, 46),
    'U': (122, 82, 48), 'u': (84, 54, 30), 'E': (190, 140, 96), 'p': (240, 150, 170),
}


def put(img, grid, c0, r0, rows):
    y0, py = grid
    for r, line in enumerate(rows):
        for c, ch in enumerate(line):
            if ch in '. ':
                continue
            xa = int(round(GX + (c0 + c) * GPX)); xb = int(round(GX + (c0 + c + 1) * GPX))
            ya = int(round(y0 + (r0 + r) * py)); yb = int(round(y0 + (r0 + r + 1) * py))
            if ch == 'l':   # 손전등 빛: 반투명 덧칠
                a = 0.6
                cur = img[ya:yb, xa:xb]
                ca = cur[..., 3:4] / 255
                rgbm = np.array((255, 244, 170.))
                cur[..., :3] = cur[..., :3] * ca * (1 - a) + rgbm * a
                cur[..., :3] /= np.maximum(ca * (1 - a) + a, 1e-6)
                cur[..., 3] = 255 * (ca[..., 0] * (1 - a) + a)
                continue
            img[ya:yb, xa:xb, :3] = PAL[ch]; img[ya:yb, xa:xb, 3] = 255


def mirror(rows):
    return [r[::-1] for r in rows]


# ── 쥔 손 (오른손 기준, 8칸 폭: 열 18..25, 손 격자 1..8행). 도구 축은 열 22를 지난다 ──
FIST_R = [            # 만화 주먹: 위쪽 엄지 주름 + 바깥쪽 손가락 마디 굴곡, 손등 음영은 몸 쪽
    "..KKKK..",
    ".KWWWWK.",
    "KqWWWWWK",
    "KqKKKKWK",
    "KqWWWWWK",
    "KqWWWWKK",
    "KqWWWWWK",
    "KqWWWWKK",
    ".KqWWWK.",
    "..KKKK..",
]
FIST_L = mirror(FIST_R)
# 오른손 주먹: 열 19..26, 손 격자 0..9행, 막대 축 = 열 23 / 왼손: 열 -17..-10, 축 = 열 -14


def clear_glove(img, side):
    """원래 장갑을 지우고 그 뒤에 가려져 있던 몸 윤곽(직선)을 복원."""
    ya, yb = 486, 700
    if side == 'R':
        img[ya:yb, 748:787, :3] = MINT; img[ya:yb, 748:787, 3] = 255
        img[ya:yb, 787:806, :3] = INK; img[ya:yb, 787:806, 3] = 255
        img[ya:yb, 806:, 3] = 0
    else:
        img[ya:yb, 236:275, :3] = MINT; img[ya:yb, 236:275, 3] = 255
        img[ya:yb, 217:236, :3] = INK; img[ya:yb, 217:236, 3] = 255
        img[ya:yb, :217, 3] = 0


def masks(img):
    rgb, al = img[..., :3], img[..., 3]
    eye = (rgb[..., 2] - rgb[..., 0] > 60) & (rgb[..., 2] > 110) & (al > 0)
    body = (rgb[..., 1] - rgb[..., 0] > 25) & (rgb[..., 2] - rgb[..., 0] > 15) & (al > 0) & ~eye
    return body, eye


def recolor(img, base, target, m):
    rgb = img[..., :3]
    if target is None:
        return
    lum = (rgb[m] / base).mean(1, keepdims=True)
    rgb[m] = np.clip(np.array(target, float) * lum, 0, 255)


def glare(img, lid_rgb):
    """도끼눈: 흰자 윗부분을 몸통색 눈꺼풀로 덮는다. 경계는 코 쪽으로 2칸마다 한 칸씩 내려가는 고른 계단 + 검은 눈꺼풀 선."""
    from scipy import ndimage as ndi
    rgb = img[..., :3]
    eye = (rgb.min(2) > 150) | ((rgb[..., 0] > 140) & (rgb[..., 1] < 110))
    eye[:290] = False; eye[530:] = False
    eye = ndi.binary_dilation(ndi.binary_fill_holes(eye), iterations=4)
    H = img.shape[0]
    for x0, x1, inner_right in ((364, 522, True), (581, 738, False)):
        n = int(np.ceil((x1 - x0) / 20))
        for i in range(n):
            xs = x0 + i * 20
            k = i if inner_right else n - 1 - i
            yb = 372 + (k // 2) * 20
            band = np.zeros(img.shape[:2], bool); band[:, max(xs - 4, 0) if i == 0 else xs: (x1 + 4) if i == n - 1 else xs + 20] = True
            lid = band & eye & (np.arange(H)[:, None] < yb)
            line = band & eye & (np.arange(H)[:, None] >= yb) & (np.arange(H)[:, None] < yb + 18)
            img[lid, :3] = lid_rgb; img[line, :3] = INK


def glasses(img):
    """안경: 두 눈 흰자 바깥을 두르는 1칸 두께 테 + 다리 + 브리지 (모서리는 깎음)."""
    t = 19
    for x0, x1 in ((364, 522), (581, 738)):
        X0, X1, Y0, Y1 = x0 - t, x1 + t, 313 - t, 512 + t
        fr = np.zeros(img.shape[:2], bool)
        fr[Y0:Y1, X0:X1] = True; fr[Y0 + t:Y1 - t, X0 + t:X1 - t] = False
        for cx, cy in ((X0, Y0), (X1 - t, Y0), (X0, Y1 - t), (X1 - t, Y1 - t)):
            fr[cy:cy + t, cx:cx + t] = False
        img[fr, :3] = PAL['f']; img[fr, 3] = 255
        # 렌즈 반사광(흰자 위 작은 대각 하이라이트)
        img[Y0 + t + 8:Y0 + t + 22, X1 - t - 40:X1 - t - 26, :3] = (210, 236, 255)
    img[372:391, 522 + t:581 - t, :3] = PAL['f']; img[372:391, 522 + t:581 - t, 3] = 255   # 브리지
    img[352:371, 276:364 - t, :3] = PAL['f']; img[352:371, 276:364 - t, 3] = 255          # 왼쪽 다리
    img[352:371, 738 + t:748, :3] = PAL['f']; img[352:371, 738 + t:748, 3] = 255          # 오른쪽 다리


HATS = {
    'hardhat': (-3, -7, [          # 공사용 안전모: 둥근 돔 + 가운데 리브 + 넓은 챙
        "......KKKKK......",
        "....KKYhhhYKK....",
        "...KhYYhhhYYYK...",
        "..KhYYyhhhyYYYK..",
        "..KYYYyhhhyYYYK..",
        "..KYYYyhhhyYYYK..",
        ".KyyyyyyyyyyyyyK.",
        "KKKKKKKKKKKKKKKKK",
        "KYYYYYYYYYYYYYYYK",
        ".KyyyyyyyyyyyyyK.",
        "..KKKKKKKKKKKKK.."]),
    'miner': (-3, -7, [            # 광부 헬멧: 어두운 돔 + 정면 헤드램프
        "......KKKKK......",
        "....KKMMMMMKK....",
        "...KMMMMMMMMMK...",
        "..KMMMKKKKKMMMK..",
        "..KMMKhLLLhKMMK..",
        "..KMMKLwLLLKMMK..",
        ".KmmmKhLLLhKmmmK.",
        "KKKKKKKKKKKKKKKKK",
        "KMMMMMMMMMMMMMMMK",
        ".KKKKKKKKKKKKKKK."]),
    'deerstalker': (-4, -7, [      # 탐정 모자: 체크 무늬 + 앞뒤 챙 + 정수리 리본
        "........KKK........",
        ".......KjKjK.......",
        ".....KKHjHjHKK.....",
        "....KjHjHjHjHjK....",
        "...KHjHjHjHjHjHK...",
        "...KjHjHjHjHjHjK...",
        ".KKKHjHjHjHjHjHKKK.",
        "KHHKKKKKKKKKKKKKHHK",
        "KKK.KHK.....KHK.KKK",
        "....KK.......KK...."]),
    'police': (-3, -7, [           # 경비/경찰 모자: 넓은 윗판 + 배지 + 금줄 + 검은 챙
        "KKKKKKKKKKKKKKKKK",
        "KNNNNNNNNNNNNNNNK",
        ".KNNNNNOOONNNNNK.",
        "..KNNNNOOONNNNK..",
        "..KnnnnnOnnnnnK..",
        "..KOOOOOOOOOOOK..",
        "..KBBBBBBBBBBBK..",
        "...KbBBBBBBBBK...",
        "....KKKKKKKKK...."]),
    'baseball': (-2, -7, [         # 야구모: 꼭지 단추 + 둥근 돔 + 앞판 흰 로고 + 오른쪽으로 뻗은 챙
        "......KK..........",
        ".....KaaK.........",
        "...KKKKKKKK.......",
        "..KAAAAAAAAK......",
        ".KAAAAAKAAAAK.....",
        ".KAAAAAKAAAAK.....",
        ".KAAAAAKAAAAKKKKK.",
        ".KaaaaaaaaaaKaaaaK",
        "KKKKKKKKKKKKKKKKK."]),
    'fedora': (-3, -8, [           # 중절모: 가운데 접힌 크라운 + 띠 + 'PRESS' 카드
        ".....KKKKKKK.....",
        "....KFFFKFFFK....",
        "....KFFFFFFFKK...",
        "...KFFFFFFFKwwK..",
        "...KFFFFFFFKwRK..",
        "...KffffffKwwwK..",
        "...KffffffKwRwK..",
        ".KKKFFFFFFFKKKKK.",
        "KFFFFFFFFFFFFFFFK",
        ".KKKKKKKKKKKKKKK."]),
}

# ── 도구 (손 격자, 오른손 축 = 열 22, 왼손 축 = 열 -13) ──
TOOLS = {
    'baton': ('R', 20, -6, [       # 지휘봉: 주먹을 비스듬히 관통 — 위는 흰 막대, 아래는 코르크 손잡이
        ".......KK",
        "......KwK",
        ".....KwK.",
        "....KwK..",
        "...KwK...",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        "..KwK....",
        ".KEEEK...",
        ".KEEEK...",
        "..KKK...."]),
    'flag': ('R', 22, -12, [       # 빨간 깃발: 금색 꼭지 + 바깥으로 나부끼는 깃발, 깃대는 주먹을 관통
        "KOK......",
        "KPKKKKK..",
        "KPKRRRRKK",
        "KPKRRRRRK",
        "KPKRRRRRK",
        "KPKrRRRRK",
        "KPKKKrRRK",
        "KPK..KKK.",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KPK......",
        "KKK......"]),
    'pencil': ('R', 22, -9, [      # 연필: 위로 흑연 심·깎은 나무, 주먹 아래로 금속 띠·분홍 지우개
        ".K.",
        "KBK",
        "KTK",
        "TTT",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "YhY",
        "GsG",
        "ppp",
        "KKK"]),
    'pencilL': ('R', 23, -9, []),
    'flashlight': ('R', 20, -10, [  # 손전등: 위로 퍼지는 빛 + 넓은 머리·렌즈, 주먹 아래로 몸통 끝
        "lLLLLLl",
        ".lLLLl.",
        "..lLl..",
        ".KKKKK.",
        ".KLLLK.",
        ".KLwLK.",
        ".KKKKK.",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KgK..",
        "..KKK.."]),
    'wrench': ('R', 19, -10, [     # 조합 스패너: 위 열린 입(오픈 엔드) + 아래 고리(박스 엔드)
        "..KK.KK..",
        ".KGK.KsK.",
        "KGGK.KsGK",
        "KGGGKGGGK",
        "KGGGGGGGK",
        ".KGGGGGK.",
        "..KKsKK..",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "...KsK...",
        "..KGGGK..",
        "..KGKGK..",
        "..KGGGK..",
        "...KKK..."]),
    'camera': ('R', 10, -2, [      # 카메라: 오른쪽 그립을 주먹이 감싸 쥠, 렌즈는 앞(왼쪽)
        "...KKKK.......",
        "..KKGGKK..KK..",
        "KKLLKGGKKKRRK.",
        "KGGGGGGGGGGGGK",
        "KBBKKKKKBBBBBK",
        "KBKgCCwCKBBBBK",
        "KBKCcCCCKBBBBK",
        "KBKCCCcCKBBBBK",
        "KBBKKKKKBBBBBK",
        "KKKKKKKKKKKKKK"]),
    'camera2': ('R', 9, -5, []),
    'paper': ('L', -19, -9, [      # 종이: 줄 친 문서, 아래 모서리를 왼손이 쥠
        "KKKKKKKKK",
        "KwwwwwwwK",
        "KwkkkkkwK",
        "KwwwwwwwK",
        "KwkkkkwwK",
        "KwwwwwwwK",
        "KwkkkkkwK",
        "KwwwwwwwK",
        "KwkkkwwwK",
        "KwwwwwwwK",
        "KwkkkkkwK",
        "KwwwwwwwK",
        "KwwwwwwwK",
        "KwwwwwwwK",
        "KKKKKKKKK"]),
}
# 종이가 손 뒤에서 왼손 주먹 위로 비스듬히 보이도록 아래 일부는 주먹이 덮는다
TOOLS['pencilL'] = TOOLS['pencil']


def camera_rows():
    W_, rows_ = 14, list(range(-5, 7))
    g = {r: ['.'] * W_ for r in rows_}
    for r in range(-2, 7):                     # 몸체
        for c in range(W_):
            g[r][c] = 'B'
    for c in range(W_):
        g[-2][c] = 'G'                          # 은색 윗판
    for r in (-4, -3):                          # 뷰파인더 혹 (오른쪽, 이전과 반대)
        for c in range(7, 11):
            g[r][c] = 'G'
    g[-3][2] = g[-3][3] = 'R'                   # 셔터 (왼쪽)
    g[-1][11] = g[-1][12] = 'L'                 # 플래시 창
    cx, cy = 5.5, 2.5                           # 둥근 렌즈
    for r in range(-1, 7):
        for c in range(0, 11):
            d = ((c + .5 - cx - .5) ** 2 + (r + .5 - cy - .5) ** 2) ** .5
            if d <= 3.7:
                g[r][c] = 'K' if d > 3.0 else 'G' if d > 2.2 else ('w' if (c - cx < -0.6 and r - cy < -0.6) else 'c' if (c - cx + r - cy) > 1 else 'C')
    # 바깥선
    out = {r: list(g[r]) for r in rows_}
    for r in rows_:
        for c in range(W_):
            if g[r][c] != '.':
                for dr, dc in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                    rr, cc = r + dr, c + dc
                    if rr not in g or not (0 <= cc < W_) or g[rr][cc] == '.':
                        out[r][c] = 'K' if g[r][c] not in 'K' else 'K'
    out[-4][2] = out[-4][3] = out[-4][1] = out[-4][4] = 'K'
    out[-3][1] = out[-3][4] = 'K'
    out[-3][2] = out[-3][3] = 'R'
    return [''.join(out[r]) for r in rows_]


def outline(cells, W_, rows_):
    """채움 칸 주위 빈 칸(4방향)에 검은 외곽선."""
    out = {r: list(cells[r]) for r in rows_}
    for r in rows_:
        for c in range(W_):
            if cells[r][c] == '.':
                for dr, dc in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                    rr, cc = r + dr, c + dc
                    if rr in cells and 0 <= cc < W_ and cells[rr][cc] not in '.K':
                        out[r][c] = 'K'
    return [''.join(out[r]) for r in rows_]


def big_flag():
    """머리 위로 솟은 깃대(열 23)에서 왼쪽으로 넓게 나부끼는 깃발(가로 12칸 × 세로 7칸): 완만한 물결 + 접힘 음영."""
    W_ = 16                    # 열 9..24 (idx 14 = 깃대)
    rows_ = list(range(-26, 13))
    g = {r: ['.'] * W_ for r in rows_}
    for r in range(-24, 12):
        g[r][14] = 'P'
    g[-25][14] = 'O'
    offs = [0, 0, 1, 1, 1, 0, 0, -1, -1, -1, 0, 0]       # 깃대에서 멀어지는 방향
    for i, w in enumerate(offs):
        c = 13 - i
        top, bot = -23 + w, -18 + w
        for r in range(top, bot + 1):
            g[r][c] = 'R'
        shade = 'e' if i == 3 else 'r' if i in (7, 8) else None   # 물결 마루는 밝게, 골은 어둡게
        if shade:
            for r in range(top + 1, bot):
                g[r][c] = shade
    return outline(g, W_, rows_)


def long_paper():
    """오른손에서 아래로 길게 늘어진 종이: 줄 친 출력물 + 끝이 말린 아랫단."""
    W_ = 10                    # 열 20..29
    rows_ = list(range(1, 25))
    g = {r: ['.'] * W_ for r in rows_}
    for r in range(2, 22):
        for c in range(1, 9):
            g[r][c] = 'w'
    for r in range(11, 20, 2):             # 손 아래로 보이는 글줄
        ln = 5 if r % 4 == 3 else 4
        for c in range(2, 2 + ln):
            g[r][c] = 'k'
    for r in range(2, 21):                 # 오른쪽 그림자(종이 두께)
        g[r][8] = 'q'
    for c in range(1, 9):                  # 앞으로 말린 아랫단
        g[21][c] = 'q'
    for c in range(2, 7):
        g[22][c] = 'w'
    g[23][3] = g[23][4] = g[23][5] = 'q'
    return outline(g, W_, rows_)


def grid_tool(W_, rows_, fill):
    g = {r: ['.'] * W_ for r in rows_}
    fill(g)
    return outline(g, W_, rows_)


def magnifier_big():
    """돋보기: 큰 원형 렌즈(테+유리+반사광) + 주먹을 관통하는 짧은 손잡이. 열 19..27, 축 = 열 23."""
    rows_ = list(range(-12, 13))
    def f(g):
        cx, cy = 5.5, -7.0
        for r in rows_:
            for c in range(11):
                d = ((c + .5 - cx) ** 2 + (r + .5 - cy) ** 2) ** .5
                if d <= 4.45:
                    g[r][c] = 'G' if d > 3.2 else ('w' if (-2.2 < c + .5 - cx < -0.6 and -2.2 < r + .5 - cy < -0.6) else 'c' if (c + r + 1 - cx - cy) > 2.2 else 'C')
        for r in (-3, -2):
            g[r][5] = 'G'                  # 목
        for r in range(-1, 12):
            g[r][5] = 'P'                  # 손잡이
    return grid_tool(11, rows_, f)


def clipboard():
    """클립보드: 갈색 판 + 은색 집게 + 체크리스트 종이(초록 체크). 열 19..28, 아래 가장자리를 주먹이 쥠."""
    rows_ = list(range(-12, 4))
    def f(g):
        for r in range(-10, 3):
            for c in range(1, 9):
                g[r][c] = 'v'
        for r in range(-11, -8):
            for c in range(3, 7):
                g[r][c] = 'G'              # 집게
        for r in range(-8, 2):
            for c in range(2, 8):
                g[r][c] = 'w'              # 종이
        for i, r in enumerate((-7, -5, -3, -1)):
            g[r][2] = 'V' if i < 3 else 'q'          # 체크박스(위 3개 완료)
            for c in range(4, 7 if i % 2 else 8):
                g[r][c] = 'k'                         # 항목 글줄
    return grid_tool(10, rows_, f)


def book():
    """하드커버 책: 짙은 빨강 표지 + 왼쪽 책등 + 금색 제목판 + 오른쪽 종이 단면. 아래를 주먹이 받쳐 쥠."""
    rows_ = list(range(-12, 4))
    def f(g):
        for r in range(-11, 3):
            g[r][1] = 'z'                  # 책등
            for c in range(2, 8):
                g[r][c] = 'Z'
            g[r][8] = 'w'                  # 종이 단면
        for r in range(-10, 2, 2):
            g[r][8] = 'q'
        for r in range(-8, -5):
            for c in range(3, 7):
                g[r][c] = 'O'              # 제목판
        for c in range(3, 7):
            g[-3][c] = 'O'                 # 금박 줄
    return grid_tool(10, rows_, f)


def squint(img, body_rgb):
    """의심하는 눈: 두 눈을 가늘게(왼쪽은 더 가늘게) 덮는 평평한 위·아래 눈꺼풀 + 오른쪽 눈 위로 치켜올린 눈썹."""
    from scipy import ndimage as ndi
    rgb = img[..., :3]
    eye = (rgb.min(2) > 150) | ((rgb[..., 0] > 150) & (rgb[..., 1] < 120) & (rgb[..., 2] > 80) & (rgb[..., 0] - rgb[..., 1] > 90))
    eye[:290] = False; eye[530:] = False
    eye = ndi.binary_dilation(ndi.binary_fill_holes(eye), iterations=4)
    Y = np.arange(img.shape[0])[:, None]
    for x0, x1, top, bot in ((360, 526, 396, 494), (577, 742, 362, 512)):
        band = np.zeros(img.shape[:2], bool); band[:, x0:x1] = True
        img[band & eye & (Y < top), :3] = body_rgb
        img[band & eye & (Y >= bot), :3] = body_rgb
        img[band & eye & (Y >= top) & (Y < top + 18), :3] = INK
    # 치켜올린 눈썹 (오른쪽 눈 위, 바깥쪽이 올라간 계단)
    for xs, ys in ((570, 318), (610, 304), (650, 290), (690, 276)):
        img[ys:ys + 20, xs:xs + 40, :3] = INK; img[ys:ys + 20, xs:xs + 40, 3] = 255


BEARD = (1, 0, [                  # 수염: 끝이 말려 올라간 콧수염 + 뾰족한 턱수염 (눈 사이 중심선 대칭)
    ".K........K.",
    "KUK.KKKK.KUK",
    "KUUKUUUUKUUK",
    ".KUUUuuUUUK.",
    "..KKUUUUKK..",
    "...KUuuUK...",
    "...KUUUUK...",
    "....KUUK....",
    ".....KK.....",
])

AGENTS = [
    # key, 이름, 역할, 몸통, 눈, 모자, 도구, 소품
    ('coordinator', 'Coordinator', '실행 조정 — 계획·점유·실행·재계획 루프', None, None, None, None, None),
    ('planner', 'Planner', 'LLM 작업 제안·우선순위', (186, 166, 232), (96, 52, 160), None, 'paperR', 'glasses'),
    ('explorer', 'Explorer', '초기 탐색·엔드포인트 발견', (244, 186, 132), (40, 128, 80), None, 'flashlight', None),
    ('worker', 'Worker', '허용된 도구 실행', (146, 196, 238), (30, 50, 110), 'hardhat', 'wrench', None),
    ('verifier', 'Verifier', '증거 기반 후보 검증', (242, 172, 198), (214, 58, 128), None, 'magbig', None),
    ('policy', 'Policy Engine', '실행 직전 정책 검사·차단', (226, 76, 76), (30, 38, 86), None, None, 'glare'),
    ('evidence', 'Evidence', '증거 수집·해시 보존', (162, 214, 124), (110, 70, 30), None, 'camera2', None),
    ('reporter', 'Reporter', 'DB 기준 보고서 초안 작성', (246, 214, 112), (58, 94, 178), None, 'pencil', None),
]


def build(agent):
    key, name, role, body, eye, hat, tool, acc = agent
    img = src.copy()
    tool2 = None
    if tool and '+' in tool:
        tool, tool2 = tool.split('+')
    for t in (tool, tool2):
        if t:
            clear_glove(img, TOOLS[t][0])
    mb, me = masks(img)
    recolor(img, MINT, body, mb); recolor(img, BLUE, eye, me)
    if acc == 'beard':
        put(img, HAND, *BEARD)
    if acc == 'glasses':
        glasses(img)
    if acc == 'squint':
        squint(img, np.median(img[560:600, 420:600, :3].reshape(-1, 3), 0))
    if acc == 'glare':
        glare(img, np.median(img[560:600, 420:600, :3].reshape(-1, 3), 0))
    if tool:
        s, c0, r0, rows = TOOLS[tool]
        put(img, HAND, c0, r0, rows)
        if s == 'R':
            put(img, HAND, 19, 0, FIST_R)
        else:
            put(img, HAND, -17, 0, FIST_L)
    if tool2:
        s2, c2, r2, rows2 = TOOLS[tool2]
        put(img, HAND, c2, r2, rows2)
        put(img, HAND, 19, 0, FIST_R) if s2 == 'R' else put(img, HAND, -17, 0, FIST_L)
    if hat:
        put(img, HEAD, *HATS[hat])
    return img


TOOLS['camera2'] = ('R', 9, -1, camera_rows())
TOOLS['bigflag'] = ('R', 9, -26, big_flag())
TOOLS['longpaper'] = ('R', 20, 1, long_paper())
TOOLS['magbig'] = ('R', 18, -12, magnifier_big())
TOOLS['clipboard'] = ('R', 19, -12, clipboard())
TOOLS['book'] = ('R', 19, -12, book())
TOOLS['paperR'] = ('R', 19, -11, TOOLS['paper'][3])

if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    for d in list(HATS.values()) + [v[1:] for v in TOOLS.values() if v[3]] + [BEARD, (0, 0, FIST_R)]:
        assert len({len(r) for r in d[2]}) == 1, d
    meta, tiles = [], []
    for ag in AGENTS:
        img = build(ag)
        p = f'{OUT}/minty-{ag[0]}.png'
        Image.fromarray(img.astype(np.uint8), 'RGBA').save(p)
        meta.append(dict(key=ag[0], name=ag[1], role=ag[2], hat=ag[5], tool=ag[6], acc=ag[7], path=p))
        bg = Image.new('RGBA', (1024, 1024), (40, 44, 52, 255)); bg.alpha_composite(Image.open(p))
        tiles.append(bg)
    json.dump(meta, open(f'{OUT}/meta.json', 'w'), ensure_ascii=False, indent=1)
    sheet = Image.new('RGBA', (1600, 800))
    for i, t in enumerate(tiles):
        sheet.paste(t.resize((400, 400), Image.NEAREST), ((i % 4) * 400, (i // 4) * 400))
    sheet.save(os.path.join(OUT, 'sheet.png'))
    big = Image.new('RGBA', (2400, 1200))
    for i, t in enumerate(tiles):
        big.paste(t.crop((40, 0, 1000, 960)).resize((600, 600), Image.NEAREST), ((i % 4) * 600, (i // 4) * 600))
    big.save(os.path.join(OUT, 'big.png'))
