import math
import os

from PIL import Image, ImageDraw, ImageFont

from feral_sprite import draw_mascot, mini_mascot, star_poly

FONT_DIR = "/usr/share/fonts/truetype/dejavu"
FONT_BOLD = os.path.join(FONT_DIR, "DejaVuSansMono-Bold.ttf")
FONT_REG = os.path.join(FONT_DIR, "DejaVuSansMono.ttf")

INK = (36, 26, 46)
PALETTES = {
    "dark": {
        "bg": (26, 19, 38),
        "bg2": (38, 27, 56),
        "panel": (43, 31, 64),
        "panel2": (58, 41, 84),
        "border": (94, 68, 126),
        "border_hi": (148, 108, 182),
        "text": (255, 241, 220),
        "muted": (203, 182, 218),
        "dim": (148, 124, 170),
        "gold": (255, 209, 102),
        "gold_dk": (214, 150, 52),
        "ember": (246, 156, 92),
        "ember_dk": (196, 96, 58),
        "emerald": (104, 214, 138),
        "emerald_dk": (44, 142, 92),
        "teal": (86, 174, 166),
        "pink": (242, 158, 174),
        "track": (68, 49, 96),
        "halo": (255, 209, 102),
    },
    "light": {
        "bg": (255, 248, 236),
        "bg2": (251, 236, 212),
        "panel": (255, 243, 226),
        "panel2": (245, 225, 199),
        "border": (211, 172, 136),
        "border_hi": (172, 126, 98),
        "text": (58, 39, 64),
        "muted": (122, 98, 120),
        "dim": (164, 138, 156),
        "gold": (240, 184, 74),
        "gold_dk": (198, 134, 44),
        "ember": (230, 132, 74),
        "ember_dk": (178, 86, 54),
        "emerald": (47, 158, 98),
        "emerald_dk": (30, 112, 72),
        "teal": (61, 143, 140),
        "pink": (217, 115, 134),
        "track": (236, 214, 186),
        "halo": (240, 184, 74),
    },
}

PIXEL_FONT = {
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
}

_FONT_CACHE = {}
_TEXT_CACHE = {}


def font(size, bold=True):
    key = (size, bold)
    if key not in _FONT_CACHE:
        path = FONT_BOLD if bold else FONT_REG
        try:
            _FONT_CACHE[key] = ImageFont.truetype(path, size)
        except OSError:
            _FONT_CACHE[key] = ImageFont.load_default()
    return _FONT_CACHE[key]


def text_rgba(text, size, fill, bold=True, tracking=1):
    key = (text, size, tuple(fill), bold, tracking)
    if key in _TEXT_CACHE:
        return _TEXT_CACHE[key]
    f = font(size, bold)
    width = sum(f.getlength(ch) for ch in text) + tracking * max(0, len(text) - 1)
    asc, desc = f.getmetrics()
    mask = Image.new("L", (int(width) + 8, asc + desc + 8), 0)
    md = ImageDraw.Draw(mask)
    x = 3
    for ch in text:
        md.text((x, 3), ch, font=f, fill=255)
        x += f.getlength(ch) + tracking
    mask = mask.point(lambda v: 255 if v >= 110 else 0)
    bbox = mask.getbbox()
    if bbox is None:
        result = Image.new("RGBA", (1, 1), (0, 0, 0, 0))
    else:
        mask = mask.crop(bbox)
        rgba = tuple(fill) if len(fill) == 4 else tuple(fill) + (255,)
        result = Image.new("RGBA", mask.size, rgba)
        result.putalpha(mask)
    _TEXT_CACHE[key] = result
    return result


def fit_text(text, size, max_w, bold=False, tracking=0):
    f = font(size, bold)
    while text and sum(f.getlength(ch) for ch in text) + tracking * max(0, len(text) - 1) > max_w:
        text = text[:-1]
    return text.rstrip(" ·-")


def paste_text(img, xy, text, size, fill, bold=True, tracking=1, anchor="lt", shadow=None, shadow_off=(2, 2)):
    layer = text_rgba(text, size, fill, bold, tracking)
    w, h = layer.size
    x, y = xy
    if anchor[0] == "m":
        x -= w // 2
    elif anchor[0] == "r":
        x -= w
    if anchor[1] == "m":
        y -= h // 2
    elif anchor[1] == "b":
        y -= h
    if shadow is not None:
        sh = text_rgba(text, size, shadow, bold, tracking)
        img.alpha_composite(sh, (x + shadow_off[0], y + shadow_off[1]))
    img.alpha_composite(layer, (x, y))
    return w, h


def dither_rect(d, box, c1, c2, step=4):
    x0, y0, x1, y1 = box
    d.rectangle((x0, y0, x1, y1), fill=c1)
    for y in range(y0, y1, step):
        for x in range(x0, x1, step):
            if ((x - x0) // step + (y - y0) // step) % 2 == 0:
                d.rectangle((x, y, min(x + step - 1, x1), min(y + step - 1, y1)), fill=c2)


def sparkle(d, cx, cy, r, color, outline=None):
    cells = [(0, 0), (0, -1), (0, 1), (-1, 0), (1, 0)]
    step = max(1, r // 2)
    for col, grow in ((outline, 1), (color, 0)) if outline else ((color, 0),):
        if col is None:
            continue
        for dx, dy in cells:
            size = max(1, (r - grow) if (dx == 0 and dy == 0) else max(1, r // 2 - grow))
            bx = cx + dx * step * 2
            by = cy + dy * step * 2
            d.rectangle((bx - size, by - size, bx + size, by + size), fill=col)


def pixel_corners(d, w, h, color, accent, inset=12, arm=24, thick=3, dot=5):
    for left in (True, False):
        for top in (True, False):
            hx = inset if left else w - inset - arm
            hy = inset if top else h - inset - thick
            d.rectangle((hx, hy, hx + arm - 1, hy + thick - 1), fill=color)
            vx = inset if left else w - inset - thick
            vy = inset if top else h - inset - arm
            d.rectangle((vx, vy, vx + thick - 1, vy + arm - 1), fill=color)
            ax = inset + 5 if left else w - inset - 5 - dot
            ay = inset + 5 if top else h - inset - 5 - dot
            d.rectangle((ax, ay, ax + dot - 1, ay + dot - 1), fill=accent)


def pixel_frame(d, w, h, p, inset=10, accent=None):
    accent = accent or p["emerald"]
    d.rectangle((inset, inset, w - inset - 1, h - inset - 1), outline=p["border"], width=2)
    d.rectangle((inset + 4, inset + 4, w - inset - 5, h - inset - 5), outline=p["panel2"], width=1)
    pixel_corners(d, w, h, p["gold"], accent, inset=inset, arm=22, thick=3, dot=5)


def wordmark_image(glint=None, pitch=14, block=12):
    letters = "FERAL"
    accents = [(104, 214, 138), (242, 158, 174), (86, 174, 166), (255, 214, 110), (242, 158, 174)]
    rows = [(255, 243, 198), (255, 224, 138), (252, 206, 106), (248, 190, 92), (242, 172, 82), (232, 150, 74), (212, 128, 70)]
    cols_total = len(letters) * 6 - 1
    width = (cols_total - 1) * pitch + block + 10
    height = 7 * pitch - (pitch - block) + 10
    img = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    ox, oy = 3, 3
    blocks = []
    for ci, ch in enumerate(letters):
        for r, bits in enumerate(PIXEL_FONT[ch]):
            for c, bit in enumerate(bits):
                if bit == "1":
                    blocks.append((ox + (ci * 6 + c) * pitch, oy + r * pitch, r, ci, c))
    for x, y, r, ci, c in blocks:
        d.rectangle((x + 7, y + 8, x + block + 7, y + block + 8), fill=INK)
    for x, y, r, ci, c in blocks:
        d.rectangle((x - 3, y - 3, x + block + 2, y + block + 2), fill=INK)
    for x, y, r, ci, c in blocks:
        base = rows[r]
        if r == 0 and c == 0:
            base = accents[ci]
        if glint is not None and abs((x + block // 2) - glint) < 12:
            base = (255, 252, 236)
        d.rectangle((x, y, x + block - 1, y + block - 1), fill=base)
        if r not in (0, 6):
            d.line((x + 1, y + 1, x + block - 3, y + 1), fill=(255, 247, 220))
    return img


def sky_frame(w, h, p, theme, seed=1):
    img = Image.new("RGBA", (w, h), p["bg"])
    d = ImageDraw.Draw(img)
    bands = 18
    for i in range(bands):
        t = i / (bands - 1)
        c = tuple(int(p["bg"][j] + (p["bg2"][j] - p["bg"][j]) * t) for j in range(3))
        y0 = i * h // bands
        y1 = (i + 1) * h // bands
        d.rectangle((0, y0, w, y1), fill=c)
    state = seed
    for _ in range(28):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        x = state % w
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        y = state % int(h * 0.82)
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        size = 1 + (state >> 9) % 2
        col = p["gold"] if theme == "dark" else p["border"]
        alpha = 110 if theme == "dark" else 130
        overlay = Image.new("RGBA", (size * 2 + 2, size * 2 + 2), (0, 0, 0, 0))
        od = ImageDraw.Draw(overlay)
        od.rectangle((size + 1 - size, size + 1 - size, size + 1 + size, size + 1 + size), fill=col + (alpha,))
        img.alpha_composite(overlay, (x, y))
    return img, d


def castle_silhouette(img, p, theme, base_x, base_y, scale=1.0):
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    c = p["border"] if theme == "dark" else p["border"]
    alpha = 90 if theme == "dark" else 80
    col = c + (alpha,)
    def r(x, y, w, h):
        d.rectangle((base_x + int(x * scale), base_y - int((y + h) * scale), base_x + int((x + w) * scale), base_y - int(y * scale)), fill=col)
    r(0, 0, 120, 34)
    r(8, 34, 22, 40)
    r(90, 34, 22, 40)
    r(44, 34, 30, 74)
    r(14, 70, 10, 20)
    r(98, 70, 10, 20)
    d.polygon([(base_x + int(44 * scale), base_y - int(108 * scale)), (base_x + int(59 * scale), base_y - int(136 * scale)), (base_x + int(74 * scale), base_y - int(108 * scale))], fill=col)
    d.polygon([(base_x + int(4 * scale), base_y - int(76 * scale)), (base_x + int(19 * scale), base_y - int(98 * scale)), (base_x + int(34 * scale), base_y - int(76 * scale))], fill=col)
    d.polygon([(base_x + int(86 * scale), base_y - int(76 * scale)), (base_x + int(101 * scale), base_y - int(98 * scale)), (base_x + int(116 * scale), base_y - int(76 * scale))], fill=col)
    windows = [(51, 52), (51, 70), (17, 48), (99, 48), (59, 16), (20, 8), (100, 8)]
    for wx, wy in windows:
        d.rectangle((base_x + int(wx * scale), base_y - int((wy + 6) * scale), base_x + int((wx + 4) * scale), base_y - int(wy * scale)), fill=p["gold"] + (alpha + 30,))
    img.alpha_composite(layer)


def halo(img, cx, cy, radius, color, theme):
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    for gy in range(-radius // 6 - 1, radius // 6 + 2):
        for gx in range(-radius // 6 - 1, radius // 6 + 2):
            dist = (gx * gx + gy * gy) ** 0.5 * 6
            if abs(dist - radius) <= 3:
                a = 46 if theme == "dark" else 38
                d.rectangle((cx + gx * 6 - 3, cy + gy * 6 - 3, cx + gx * 6 + 2, cy + gy * 6 + 2), fill=tuple(color) + (a,))
            elif dist < radius and dist > radius - 26:
                a = 16 if theme == "dark" else 12
                d.rectangle((cx + gx * 6 - 3, cy + gy * 6 - 3, cx + gx * 6 + 2, cy + gy * 6 + 2), fill=tuple(color) + (a,))
    img.alpha_composite(layer)


def cloud(img, x, y, scale, color, alpha=120):
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    blocks = [(0, 12, 46, 12), (8, 4, 28, 10), (26, 0, 30, 10), (40, 8, 22, 8), (56, 14, 26, 8)]
    for bx, by, bw, bh in blocks:
        d.rectangle((x + bx * scale, y + by * scale, x + (bx + bw) * scale, y + (by + bh) * scale), fill=tuple(color) + (alpha,))
    img.alpha_composite(layer)


def hero_frame(theme, f, n, stats):
    p = PALETTES[theme]
    W, H = 960, 360
    img, d = sky_frame(W, H, p, theme, seed=17)
    halo(img, 158, 168, 128, p["halo"], theme)
    d = ImageDraw.Draw(img)
    cloud(img, 286, 34, 1, p["border_hi"] if theme == "dark" else (255, 255, 255), 46 if theme == "dark" else 150)
    cloud(img, 742, 12, 1, p["border_hi"] if theme == "dark" else (255, 255, 255), 36 if theme == "dark" else 130)
    cloud(img, 610, 254, 1, p["border_hi"] if theme == "dark" else (255, 255, 255), 28 if theme == "dark" else 110)
    castle_silhouette(img, p, theme, 780, 352, 0.95)
    d = ImageDraw.Draw(img)

    phase = 2 * math.pi * f / n
    for i, (tx, ty, col, size) in enumerate(
        [(300, 60, p["gold"], 4), (912, 66, p["emerald"], 4), (300, 120, p["pink"], 3), (66, 42, p["emerald"], 4), (262, 286, p["gold"], 3), (924, 300, p["pink"], 4)]
    ):
        pulse = (math.sin(phase + i * 1.3) + 1) / 2
        if pulse > 0.35:
            sparkle(d, tx, ty, size if pulse > 0.7 else max(2, size - 2), p[col] if isinstance(col, str) else col, outline=INK)

    pixel_frame(d, W, H, p, inset=10)

    bob = round(math.sin(phase) * 2.5)
    tail = round((math.sin(phase * 1.0) + 1) * 2.2)
    blink = f in (n - 5, n - 4)
    twitch = f in (3, 4)
    shine = f in (6, 7)
    d.ellipse((74, 328, 236, 346), fill=INK + (110 if theme == "dark" else 70,))
    d.rectangle((54, 330, 252, 338), fill=p["border"])
    d.rectangle((62, 336, 244, 340), fill=p["panel2"])
    for gx in (72, 100, 196, 228):
        d.rectangle((gx, 326, gx + 6, 331), fill=p["emerald"])
        d.rectangle((gx + 2, 322, gx + 4, 327), fill=p["emerald"])
    mascot = draw_mascot(blink=blink, ear_twitch=twitch, tail_lift=tail, shine=shine, scale=2)
    img.alpha_composite(mascot, (36, 58 + bob))
    d = ImageDraw.Draw(img)

    glint = None
    if 4 <= f <= 12:
        glint = 392 + int((f - 4) / 8 * 400)
    wm = wordmark_image(glint=glint)
    img.alpha_composite(wm, (376, 64))
    d = ImageDraw.Draw(img)
    paste_text(img, (388, 182), "SCOPE-BOUND VERIFICATION HARNESS", 11, p["muted"], tracking=2, shadow=INK if theme == "dark" else None)
    paste_text(img, (386, 204), "CANDIDATES IN. PROOF OR REASON OUT.", 15, p["text"], tracking=1, shadow=INK)
    d = ImageDraw.Draw(img)
    d.rectangle((388, 230, 898, 231), fill=p["border"])
    d.rectangle((388, 230, 420, 231), fill=p["emerald"])
    d.rectangle((866, 230, 898, 231), fill=p["pink"])

    labels = ["SCOPE", "HUNT", "REPLAY", "PROOF OR REASON"]
    active = min(3, f * 4 // n)
    xs = [388, 518, 648, 778]
    widths = [112, 112, 112, 140]
    for i, (x, w, label) in enumerate(zip(xs, widths, labels)):
        y = 246
        is_active = i == active
        fill = p["panel2"] if is_active else p["panel"]
        border = p["gold"] if is_active else p["border"]
        if is_active and f % 2 == 0:
            border = p["text"]
        d.rectangle((x, y, x + w, y + 34), fill=fill)
        d.rectangle((x, y, x + w, y + 34), outline=border, width=2)
        col = p["text"] if is_active else p["muted"]
        icon_col = p["gold"] if is_active else p["border_hi"]
        d.polygon(star_poly(x + 16, y + 17, 6 if is_active else 5, 2.4), fill=icon_col)
        paste_text(img, (x + 28, y + 10), label, 11 if len(label) < 12 else 10, col, tracking=1)
        d = ImageDraw.Draw(img)
    for x in (506, 636, 766):
        cx, cy = x, 263
        d.polygon([(cx - 4, cy - 6), (cx + 4, cy), (cx - 4, cy + 6), (cx - 4, cy + 2), (cx, cy), (cx - 4, cy - 2)], fill=p["border_hi"])

    d.rectangle((388, 298, 898, 320), fill=p["panel"])
    d.rectangle((388, 298, 898, 320), outline=p["border"], width=1)
    d.rectangle((394, 303, 398, 315), fill=p["emerald"])
    d.rectangle((888, 303, 892, 315), fill=p["pink"])
    badge = f"{stats['crates']} CRATES · ZERO UNSAFE · ONE BINARY · LIVE-VERIFIED RUNS"
    paste_text(img, (643, 309), badge, 10, p["text"], tracking=1, anchor="mm")
    for sx in (72, 244):
        d.rectangle((sx - 2, 334, sx + 2, 338), fill=p["gold"])
    return img.convert("RGB")


def showcase_frame(theme, f, n):
    p = PALETTES[theme]
    W, H = 420, 588
    img, d = sky_frame(W, H, p, "dark", seed=7)
    halo(img, 210, 312, 158, p["halo"], "dark")
    d = ImageDraw.Draw(img)
    cloud(img, 44, 70, 0.7, p["border_hi"], 40)
    cloud(img, 280, 106, 0.7, p["border_hi"], 32)
    pixel_frame(d, W, H, p, inset=8)

    wm = wordmark_image(pitch=8, block=7)
    img.alpha_composite(wm, (W // 2 - wm.width // 2 + 2, 20))
    d = ImageDraw.Draw(img)
    paste_text(img, (W // 2, 112), "PROOF KEEPER OF THE LEASH", 11, p["muted"], tracking=2, anchor="mt", shadow=INK)

    phase = 2 * math.pi * f / n
    bob = round(math.sin(phase) * 3)
    tail = round((math.sin(phase * 1.0) + 1) * 2.5)
    blink = f in (n - 5, n - 4)
    twitch = f in (4, 5)
    shine = f in (7, 8, 9)
    d = ImageDraw.Draw(img)
    for i, (sx, sy, col, r) in enumerate([(46, 176, "gold", 5), (374, 196, "emerald", 5), (376, 418, "pink", 4), (48, 414, "emerald", 4), (60, 272, "pink", 3), (362, 316, "gold", 4)]):
        pulse = (math.sin(phase * 1.5 + i) + 1) / 2
        if pulse > 0.3:
            sparkle(d, sx, sy, r if pulse > 0.7 else max(2, r - 2), p[col], outline=INK)
    d.rectangle((84, 444, 336, 452), fill=p["border"])
    d.rectangle((100, 456, 320, 470), fill=INK)
    d.rectangle((102, 456, 318, 468), fill=p["border"])
    mascot = draw_mascot(blink=blink, ear_twitch=twitch, tail_lift=tail, shine=shine, scale=3)
    img.alpha_composite(mascot, (30, 118 + bob))
    d = ImageDraw.Draw(img)
    d.rectangle((110, 548, 310, 550), fill=p["border"])
    d.rectangle((132, 554, 288, 555), fill=p["border"])
    paste_text(img, (W // 2, 562), "HUNTS CANDIDATES · NEVER LEAVES SCOPE", 9, p["muted"], tracking=1, anchor="mt")
    return img.convert("RGB")


def stage_icon(d, p, kind, cx, cy, active):
    ink = INK
    hi = p["emerald"] if active else p["border_hi"]
    gold = p["gold"] if active else p["gold_dk"]
    if kind == "scope":
        d.polygon([(cx - 18, cy - 16), (cx, cy - 22), (cx + 18, cy - 16), (cx + 18, cy + 2), (cx, cy + 22), (cx - 18, cy + 2)], fill=ink)
        d.polygon([(cx - 14, cy - 13), (cx, cy - 18), (cx + 14, cy - 13), (cx + 14, cy + 1), (cx, cy + 17), (cx - 14, cy + 1)], fill=hi)
        d.polygon([(cx - 10, cy - 10), (cx, cy - 14), (cx + 10, cy - 10), (cx + 10, cy + 0), (cx, cy + 12), (cx - 10, cy + 0)], fill=p["panel"])
        d.line(((cx - 7, cy), (cx - 1, cy + 6)), fill=ink, width=5)
        d.line(((cx - 1, cy + 6), (cx + 8, cy - 6)), fill=ink, width=5)
        d.line(((cx - 7, cy), (cx - 1, cy + 6)), fill=p["emerald"], width=3)
        d.line(((cx - 1, cy + 6), (cx + 8, cy - 6)), fill=p["emerald"], width=3)
    elif kind == "hunt":
        d.ellipse((cx - 20, cy - 20, cx + 8, cy + 8), fill=ink)
        d.ellipse((cx - 16, cy - 16, cx + 4, cy + 4), fill=gold)
        d.ellipse((cx - 11, cy - 11, cx - 1, cy - 1), fill=p["panel"])
        d.line((cx + 4, cy + 4, cx + 18, cy + 18), fill=ink, width=8)
        d.line((cx + 4, cy + 4, cx + 18, cy + 18), fill=hi, width=4)
        sparkle(d, cx - 10, cy - 10, 3, p["text"])
        sparkle(d, cx + 14, cy - 14, 5, p["pink"], outline=ink)
    elif kind == "replay":
        d.rectangle((cx - 24, cy - 18, cx + 24, cy + 18), fill=ink)
        d.rectangle((cx - 20, cy - 14, cx + 20, cy + 14), fill=p["panel"])
        d.rectangle((cx - 20, cy - 14, cx + 20, cy - 6), fill=hi)
        for i, col in enumerate((p["pink"], p["gold"], p["emerald"])):
            d.rectangle((cx - 16 + i * 6, cy - 12, cx - 13 + i * 6, cy - 9), fill=col)
        d.rectangle((cx - 14, cy - 1, cx - 4, cy + 2), fill=p["emerald"])
        d.rectangle((cx - 14, cy + 6, cx + 2, cy + 9), fill=p["muted"])
        d.rectangle((cx + 6, cy - 2, cx + 15, cy + 8), fill=hi)
        d.polygon([(cx + 5, cy + 8), (cx + 8, cy + 12), (cx + 11, cy + 8)], fill=ink)
        d.polygon([(cx + 5, cy - 2), (cx + 8, cy - 6), (cx + 11, cy - 2)], fill=ink)
    else:
        d.polygon(star_poly(cx, cy - 1, 24, 12, 8), fill=ink)
        d.polygon(star_poly(cx, cy - 1, 20, 9, 8), fill=gold)
        d.ellipse((cx - 13, cy - 14, cx + 13, cy + 12), fill=ink)
        d.ellipse((cx - 10, cy - 11, cx + 10, cy + 9), fill=hi if active else p["emerald_dk"])
        d.line(((cx - 5, cy - 1), (cx - 1, cy + 4)), fill=ink, width=5)
        d.line(((cx - 1, cy + 4), (cx + 7, cy - 5)), fill=ink, width=5)
        d.line(((cx - 5, cy - 1), (cx - 1, cy + 4)), fill=p["text"], width=3)
        d.line(((cx - 1, cy + 4), (cx + 7, cy - 5)), fill=p["text"], width=3)
        d.polygon([(cx - 12, cy + 12), (cx - 4, cy + 18), (cx - 6, cy + 28), (cx - 14, cy + 22)], fill=ink)
        d.polygon([(cx + 12, cy + 12), (cx + 4, cy + 18), (cx + 6, cy + 28), (cx + 14, cy + 22)], fill=p["pink"])


def flow_frame(theme, f, n):
    p = PALETTES[theme]
    ink = INK
    W, H = 960, 314
    img, d = sky_frame(W, H, p, theme, seed=23)
    cloud(img, 16, 190, 0.8, p["border_hi"] if theme == "dark" else (255, 255, 255), 30 if theme == "dark" else 120)
    cloud(img, 848, 208, 0.8, p["border_hi"] if theme == "dark" else (255, 255, 255), 26 if theme == "dark" else 110)
    d = ImageDraw.Draw(img)
    sparkle(d, 28, 28, 6, p["gold"], outline=INK)
    paste_text(img, (44, 18), "THE PROOF GATE", 15, p["text"], tracking=3, shadow=INK)
    paste_text(img, (W - 28, 24), "FOUR STEPS · ONE LEASH", 10, p["muted"], tracking=2, anchor="rt", shadow=INK if theme == "dark" else None)
    d.rectangle((24, 48, W - 24, 49), fill=p["border"])
    d.rectangle((24, 48, 120, 49), fill=p["gold"])
    d.rectangle((W - 120, 48, W - 24, 49), fill=p["emerald"])

    active = min(3, f * 4 // n)
    cards = [
        ("SCOPE", "scope", "Rust policy first:", "targets · windows · classes", "POLICY"),
        ("HUNT", "hunt", "Planner, scanner, or", "agent sends candidates", "CANDIDATES"),
        ("REPLAY", "replay", "Fresh sandbox per case.", "Roles + negative controls", "ISOLATED"),
        ("PROOF OR REASON", "seal", "No proof, no confirmation.", "Reason stays in the ledger", "EVIDENCE"),
    ]
    xs = [24, 258, 492, 726]
    for i, ((title, kind, line1, line2, tag), x) in enumerate(zip(cards, xs)):
        y = 96 if i != active else 92
        w, h = 210, 180
        is_active = i == active
        border = p["gold"] if is_active else p["border"]
        if is_active and f % 2 == 0:
            border = p["text"]
        d.rectangle((x + 4, y + 5, x + w + 4, y + h + 5), fill=INK if theme == "dark" else p["border"])
        d.rectangle((x, y, x + w, y + h), fill=p["panel2"] if is_active else p["panel"])
        d.rectangle((x, y, x + w, y + h), outline=border, width=2 if is_active else 1)
        d.rectangle((x + 13, y + 11, x + 18, y + 16), fill=p["emerald"])
        d.rectangle((x + 21, y + 11, x + 26, y + 16), fill=p["gold"])
        d.rectangle((x + 29, y + 11, x + 34, y + 16), fill=p["pink"])
        paste_text(img, (x + 42, y + 9), title, 12 if len(title) < 12 else 11, p["text"], tracking=1)
        paste_text(img, (x + w - 12, y + 10), f"0{i + 1}", 10, p["dim"], tracking=1, anchor="rt")
        d.rectangle((x + 13, y + 24, x + w - 13, y + 25), fill=p["border"])
        stage_icon(d, p, kind, x + w // 2, y + 52, is_active)
        if i == 3:
            for off, label, col, ok in ((0, "CONFIRMED", p["emerald"], True), (22, "REJECTED", p["pink"], False)):
                sy = y + 100 + off
                d.rectangle((x + 22, sy, x + w - 22, sy + 17), fill=p["panel"], outline=col, width=1)
                bx, by = x + 31, sy + 8
                if ok:
                    d.line(((bx - 3, by), (bx, by + 3)), fill=ink, width=5)
                    d.line(((bx, by + 3), (bx + 5, by - 4)), fill=ink, width=5)
                    d.line(((bx - 3, by), (bx, by + 3)), fill=col, width=3)
                    d.line(((bx, by + 3), (bx + 5, by - 4)), fill=col, width=3)
                else:
                    d.line(((bx - 3, by - 3), (bx + 3, by + 3)), fill=ink, width=5)
                    d.line(((bx + 3, by - 3), (bx - 3, by + 3)), fill=ink, width=5)
                    d.line(((bx - 3, by - 3), (bx + 3, by + 3)), fill=col, width=3)
                    d.line(((bx + 3, by - 3), (bx - 3, by + 3)), fill=col, width=3)
                paste_text(img, (x + 44, sy + 4), label, 9, col, tracking=1)
            d.rectangle((x + 22, y + 146, x + w - 22, y + 147), fill=p["border"])
            d.rectangle((x + 22, y + 154, x + 30, y + 162), fill=p["gold"] if is_active else p["border_hi"])
            paste_text(img, (x + 36, y + 153), tag, 9, p["muted"], tracking=1)
        else:
            d.rectangle((x + 13, y + 92, x + w - 13, y + 93), fill=p["border"])
            paste_text(img, (x + 15, y + 104), line1, 10, p["text"], tracking=0)
            paste_text(img, (x + 15, y + 122), line2, 10, p["muted"], tracking=0)
            d.rectangle((x + 15, y + 146, x + 23, y + 154), fill=p["gold"] if is_active else p["border_hi"])
            paste_text(img, (x + 29, y + 148), tag, 9, p["dim"], tracking=1)
        if is_active:
            d.rectangle((x + 9, y + h - 11, x + w - 9, y + h - 8), fill=p["panel"])
            lit = int((x + 18) + ((f % (n // 4)) / max(1, (n // 4) - 1)) * (w - 44))
            d.rectangle((x + 10, y + h - 11, lit, y + h - 8), fill=p["emerald"])
    for i, x in enumerate((246, 480, 714)):
        cx, cy = x, 170
        col = p["gold"] if i < active else p["border_hi"]
        d.rectangle((cx - 5, cy - 2, cx + 1, cy + 2), fill=col)
        d.polygon([(cx, cy - 7), (cx + 6, cy), (cx, cy + 7)], fill=col)

    hop = 0
    step_frame = f % max(1, n // 4)
    if step_frame < 3:
        hop = -3 + step_frame * 1
    marker = mini_mascot(height=56, blink=(f in (n - 5, n - 4)), tail_lift=round((math.sin(2 * math.pi * f / n) + 1) * 2))
    mx = xs[active] + 105 - marker.width // 2
    my = 94 - marker.height + hop
    img.alpha_composite(marker, (mx, my))
    d = ImageDraw.Draw(img)

    d.rectangle((242, 288, 718, 310), fill=INK)
    d.rectangle((240, 286, 716, 307), fill=p["panel"], outline=p["border"], width=1)
    sparkle(d, 256, 297, 4, p["emerald"])
    sparkle(d, 700, 297, 4, p["pink"])
    paste_text(img, (478, 297), "Every stage is enforced in Rust. Nothing skips the leash.", 10, p["text"], tracking=1, anchor="mm")
    return img.convert("RGB")


def metrics_image(theme, rows, stats):
    p = PALETTES[theme]
    W, H = 960, 288
    img, d = sky_frame(W, H, p, theme, seed=31)
    pixel_frame(d, W, H, p, inset=8, accent=p["pink"])
    avatar = mini_mascot(height=44)
    img.alpha_composite(avatar, (22, 10))
    d = ImageDraw.Draw(img)
    paste_text(img, (68, 14), "FERAL // MEASURED VERIFICATION RUNS", 13, p["text"], tracking=1, shadow=INK if theme == "dark" else None)
    d.rectangle((68, 32, 150, 33), fill=p["gold"])
    d.rectangle((150, 32, 196, 33), fill=p["emerald"])
    d.rectangle((196, 32, 232, 33), fill=p["pink"])
    legend = [("CONFIRMED", "emerald"), ("WALL / SPEED", "gold"), ("REJECTED", "border_hi")]
    lx = 636
    for label, col in legend:
        d.rectangle((lx, 17, lx + 7, 24), fill=p[col])
        paste_text(img, (lx + 11, 15), label, 9, p["muted"], tracking=1)
        lx += 104

    headers = [(30, "RUN"), (224, "WALL CLOCK"), (420, "CONFIRMED / REJECTED"), (606, "PRECISION"), (764, "TOKENS / CONFIRMED")]
    for hx, label in headers:
        paste_text(img, (hx, 44), label, 9, p["dim"], tracking=1)
    d.rectangle((24, 58, W - 24, 59), fill=p["border"])
    max_wall = max(r["wall"] for r in rows) or 1.0
    for idx, row in enumerate(rows):
        y = 66 + idx * 47
        if idx % 2 == 0:
            d.rectangle((20, y - 4, W - 20, y + 38), fill=p["panel"])
            d.rectangle((20, y - 4, 24, y + 38), fill=p["border"])
        paste_text(img, (30, y), row["label"], 12, p["text"], tracking=1, shadow=INK if theme == "dark" else None)
        paste_text(img, (30, y + 19), fit_text(row["sub"], 8, 178, False, 0), 8, p["muted"], tracking=0)
        paste_text(img, (224, y), row["wall_label"], 12, p["gold"], tracking=1, shadow=INK if theme == "dark" else None)
        lit = max(1, round(row["wall"] / max_wall * 12)) if row["wall"] > 0 else 0
        seg_w = 8
        for s in range(12):
            sx = 224 + s * (seg_w + 2)
            d.rectangle((sx, y + 22, sx + seg_w - 1, y + 29), fill=p["gold"] if s < lit else p["track"])
        paste_text(img, (420, y), f"{row['confirmed']} / {row['rejected']}", 12, p["text"], tracking=1, shadow=INK if theme == "dark" else None)
        sx = 420
        for _ in range(row["confirmed"]):
            d.rectangle((sx, y + 22, sx + 7, y + 29), fill=p["emerald"])
            sx += 10
        if row["confirmed"] == 0:
            d.rectangle((sx, y + 22, sx + 7, y + 29), outline=p["border"], width=1)
            sx += 10
        for _ in range(row["rejected"]):
            d.rectangle((sx, y + 22, sx + 7, y + 29), fill=p["border_hi"])
            sx += 10
        prec_col = p["emerald"] if row["precision_value"] == 100 else p["text"]
        paste_text(img, (606, y), row["precision"], 12, prec_col, tracking=1, shadow=INK if theme == "dark" else None)
        if row["precision_value"] is None:
            plit = 0
        else:
            plit = round(row["precision_value"] / 100 * 10)
        for s in range(10):
            sx2 = 606 + s * (8 + 2)
            d.rectangle((sx2, y + 22, sx2 + 7, y + 29), fill=p["emerald"] if s < plit else p["track"])
        token_label = "n/a" if row["tokens_per"] == "n/a" else f"{row['tokens_per']} tok"
        paste_text(img, (764, y), token_label, 12, p["text"], tracking=1, shadow=INK if theme == "dark" else None)
        paste_text(img, (764, y + 18), f"{row['total_tokens']} total tokens", 9, p["muted"], tracking=0)

    d.rectangle((24, 212, W - 24, 213), fill=p["border"])
    paste_text(img, (28, 222), "ENGINEERING FOOTPRINT", 9, p["dim"], tracking=2)
    items = [
        (str(stats["crates"]), "WORKSPACE CRATES"),
        (str(stats["deps"]), "TRANSITIVE DEPS"),
        ("0", "UNSAFE CODE"),
        (str(stats["comments"]), "RATCHET COMMENT LINES"),
        (stats["ui_kb"], "EMBEDDED DAG UI"),
    ]
    for i, (value, label) in enumerate(items):
        x = 28 + i * 186
        paste_text(img, (x, 238), value, 19, p["text"], tracking=1, shadow=INK if theme == "dark" else None)
        paste_text(img, (x, 264), label, 8, p["muted"], tracking=1)
        if i < len(items) - 1:
            d.rectangle((x + 160, 234, x + 161, 272), fill=p["border"])
            sparkle(d, x + 170, 246, 3, p["gold"])
    sparkle(d, 922, 30, 6, p["gold"], outline=INK)
    sparkle(d, 900, 254, 4, p["pink"])
    return img.convert("RGB")


def save_gif(path, frames, duration):
    paletted = [frame.convert("P", palette=Image.Palette.ADAPTIVE, colors=128) for frame in frames]
    paletted[0].save(path, save_all=True, append_images=paletted[1:], duration=duration, loop=0, optimize=True, disposal=2)


def hero_frames(theme, stats, n=16):
    return [hero_frame(theme, f, n, stats) for f in range(n)]


def showcase_frames(n=16):
    return [showcase_frame("dark", f, n) for f in range(n)]


def flow_frames(theme, n=16):
    return [flow_frame(theme, f, n) for f in range(n)]
