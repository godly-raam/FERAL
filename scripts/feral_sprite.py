import math

from PIL import Image, ImageDraw

P = {
    "K": (36, 26, 46, 255),
    "k": (58, 42, 66, 255),
    "W": (255, 247, 238, 255),
    "w": (245, 228, 208, 255),
    "c": (222, 194, 170, 255),
    "s": (178, 148, 138, 255),
    "F": (246, 156, 92, 255),
    "f": (218, 116, 66, 255),
    "r": (168, 76, 58, 255),
    "O": (255, 194, 128, 255),
    "T": (86, 174, 166, 255),
    "t": (46, 122, 128, 255),
    "E": (126, 230, 146, 255),
    "G": (48, 164, 104, 255),
    "D": (28, 102, 82, 255),
    "P": (18, 36, 34, 255),
    "H": (255, 255, 255, 255),
    "B": (242, 158, 150, 255),
    "S": (58, 178, 116, 255),
    "s2": (32, 124, 84, 255),
    "d": (20, 82, 62, 255),
    "L": (132, 232, 168, 255),
    "Y": (255, 214, 110, 255),
    "y": (216, 156, 50, 255),
    "M": (92, 52, 68, 255),
    "N": (255, 241, 204, 255),
}


def star_poly(cx, cy, ro, ri, n=4, rot=-1.5708):
    pts = []
    for i in range(n * 2):
        a = rot + i * math.pi / n
        r = ro if i % 2 == 0 else ri
        pts.append((cx + math.cos(a) * r, cy + math.sin(a) * r))
    return pts


def draw_mascot(blink=False, ear_twitch=False, tail_lift=0, shine=0, scale=1, leash=True):
    S = 120, 140
    img = Image.new("RGBA", S, (0, 0, 0, 0))

    tail = Image.new("RGBA", S, (0, 0, 0, 0))
    td = ImageDraw.Draw(tail)
    lift = tail_lift
    pts = [(72, 122), (90, 124 - lift), (106, 112 - lift), (110, 92 - lift), (104, 72 - lift * 2), (95, 58 - lift * 2)]
    widths = [18, 20, 22, 22, 19, 16]
    for i in range(len(pts) - 1):
        x0, y0 = pts[i]
        x1, y1 = pts[i + 1]
        for j in range(16):
            k = j / 15
            xx = x0 + (x1 - x0) * k
            yy = y0 + (y1 - y0) * k
            w = widths[i] + (widths[i + 1] - widths[i]) * k + 5
            td.ellipse((xx - w / 2, yy - w / 2, xx + w / 2, yy + w / 2), fill=P["K"])
    td.polygon([(106, 104 - lift), (117, 100 - lift), (110, 92 - lift)], fill=P["K"])
    td.polygon([(112, 86 - lift), (119, 80 - lift), (109, 76 - lift * 2)], fill=P["K"])
    td.polygon([(104, 108 - lift), (112, 116 - lift), (98, 116 - lift)], fill=P["K"])
    for i in range(len(pts) - 1):
        x0, y0 = pts[i]
        x1, y1 = pts[i + 1]
        for j in range(16):
            k = j / 15
            xx = x0 + (x1 - x0) * k
            yy = y0 + (y1 - y0) * k
            w = widths[i] + (widths[i + 1] - widths[i]) * k
            td.ellipse((xx - w / 2, yy - w / 2, xx + w / 2, yy + w / 2), fill=P["F"])
    for i in range(1, len(pts) - 2):
        x0, y0 = pts[i]
        x1, y1 = pts[i + 1]
        for j in range(12):
            k = j / 11
            xx = x0 + (x1 - x0) * k - 3
            yy = y0 + (y1 - y0) * k + 4
            td.ellipse((xx - 5, yy - 5, xx + 4, yy + 5), fill=P["f"])
    for hx, hy in [(101, 113 - lift), (108, 96 - lift), (105, 80 - lift * 2), (98, 66 - lift * 2)]:
        td.ellipse((hx - 3, hy - 5, hx + 2, hy + 2), fill=P["O"])
    tx, ty = pts[-1]
    td.ellipse((tx - 11, ty - 12, tx + 11, ty + 9), fill=P["K"])
    td.ellipse((tx - 8, ty - 9, tx + 8, ty + 5), fill=P["W"])
    td.ellipse((tx - 4, ty - 2, tx + 5, ty + 5), fill=P["c"])
    td.ellipse((tx - 6, ty - 8, tx + 1, ty - 2), fill=P["H"])
    img.alpha_composite(tail)

    d = ImageDraw.Draw(img)
    d.ellipse((38, 86, 82, 134), fill=P["K"])
    d.ellipse((41, 86, 79, 130), fill=P["F"])
    d.ellipse((46, 94, 74, 130), fill=P["W"])
    d.ellipse((65, 100, 78, 130), fill=P["w"])
    d.ellipse((68, 106, 80, 128), fill=P["f"])
    d.ellipse((71, 92, 81, 122), fill=P["f"])
    d.ellipse((48, 100, 67, 129), fill=P["W"])
    for px in (45, 63):
        d.ellipse((px, 122, px + 16, 137), fill=P["K"])
        d.ellipse((px + 2, 123, px + 14, 134), fill=P["w"])
        d.arc((px + 2, 123, px + 14, 134), 20, 160, fill=P["c"], width=1)
        d.line((px + 8, 128, px + 8, 134), fill=P["c"])
        d.line((px + 4, 130, px + 4, 134), fill=P["c"])
        d.line((px + 12, 130, px + 12, 134), fill=P["c"])

    d.rounded_rectangle((39, 88, 81, 102), radius=6, fill=P["K"])
    d.rounded_rectangle((42, 89, 78, 98), radius=4, fill=P["S"])
    d.rounded_rectangle((45, 90, 70, 92), radius=1, fill=P["L"])
    d.rounded_rectangle((42, 95, 78, 98), radius=1, fill=P["s2"])
    d.rounded_rectangle((36, 94, 48, 118), radius=4, fill=P["K"])
    d.rounded_rectangle((38, 95, 46, 114), radius=3, fill=P["S"])
    d.rounded_rectangle((38, 108, 46, 114), radius=2, fill=P["s2"])
    d.rounded_rectangle((38, 96, 41, 110), radius=1, fill=P["L"])
    d.line((42, 100, 42, 112), fill=P["d"])

    hd = Image.new("RGBA", S, (0, 0, 0, 0))
    h = ImageDraw.Draw(hd)
    et = 3 if ear_twitch else 0
    left_ear = [(27, 46), (13, 10 - et), (16, 4 - et), (24, 9 - et), (33, 0 - et), (40, 14 - et), (47, 24), (52, 38)]
    right_ear = [(93, 46), (107, 10), (104, 4), (96, 9), (87, 0), (80, 14), (73, 24), (68, 38)]
    for ear in (left_ear, right_ear):
        h.polygon(ear, fill=P["K"])
    le_in = [(31, 42), (18, 12 - et), (21, 9 - et), (26, 13 - et), (33, 5 - et), (38, 17 - et), (44, 27), (47, 38)]
    re_in = [(89, 42), (102, 12), (99, 9), (94, 13), (87, 5), (82, 17), (76, 27), (73, 38)]
    for ear in (le_in, re_in):
        h.polygon(ear, fill=P["F"])
    le_t = [(33, 38), (25, 20 - et), (29, 19 - et), (34, 12 - et), (37, 22 - et), (41, 29), (43, 38)]
    re_t = [(87, 38), (95, 20), (91, 19), (86, 12), (83, 22), (79, 29), (77, 38)]
    for ear in (le_t, re_t):
        h.polygon(ear, fill=P["T"])
    h.polygon([(16, 4 - et), (24, 9 - et), (28, 17 - et), (22, 8 - et)], fill=P["r"])
    h.polygon([(104, 4), (96, 9), (92, 17), (98, 8)], fill=P["r"])
    h.line((20, 14 - et, 27, 26 - et), fill=P["O"], width=2)
    h.line((100, 14, 93, 26), fill=P["O"], width=2)
    h.polygon([(36, 28), (47, 34), (43, 41), (35, 36)], fill=P["K"])
    h.polygon([(84, 28), (73, 34), (77, 41), (85, 36)], fill=P["K"])
    h.polygon([(38, 30), (45, 34), (42, 38), (37, 34)], fill=P["W"])
    h.polygon([(82, 30), (75, 34), (78, 38), (83, 34)], fill=P["W"])

    def cheek(sign):
        outer = [(40, 58), (27, 66), (16, 74), (26, 78), (12, 88), (27, 90), (20, 100), (40, 98)]
        h.polygon([(60 + sign * (x - 60), y) for x, y in outer], fill=P["K"])
        inner = [(40, 62), (29, 68), (21, 74), (29, 78), (17, 86), (30, 88), (25, 96), (41, 94)]
        h.polygon([(60 + sign * (x - 60), y) for x, y in inner], fill=P["W"])
        shade = [(23, 74), (28, 77), (19, 85), (25, 87), (24, 94), (32, 92), (34, 86)]
        h.polygon([(60 + sign * (x - 60), y) for x, y in shade], fill=P["w"])
        tip = [(16, 74), (25, 77), (13, 88), (25, 89)]
        h.polygon([(60 + sign * (x - 60), y) for x, y in tip], fill=P["F"])

    cheek(-1)
    cheek(1)
    h.ellipse((25, 30, 95, 98), fill=P["K"])
    h.ellipse((27, 33, 93, 95), fill=P["w"])
    h.ellipse((27, 31, 93, 74), fill=P["F"])
    h.chord((27, 32, 93, 90), 180, 360, fill=P["F"])
    h.ellipse((27, 41, 93, 88), fill=P["w"])
    h.polygon([(27, 70), (37, 68), (39, 80), (31, 84), (26, 78)], fill=P["F"])
    h.polygon([(93, 70), (83, 68), (81, 80), (89, 84), (94, 78)], fill=P["F"])
    h.polygon([(28, 72), (34, 71), (35, 78), (30, 80)], fill=P["O"])
    h.polygon([(92, 72), (86, 71), (85, 78), (90, 80)], fill=P["O"])
    h.polygon([(50, 34), (56, 22), (58, 34), (64, 20), (65, 35), (72, 26), (68, 40), (62, 36), (60, 43), (55, 37), (51, 41)], fill=P["K"])
    h.polygon([(53, 34), (57, 25), (59, 36), (64, 23), (64, 36), (69, 29), (66, 38), (62, 34), (60, 40), (56, 35), (53, 38)], fill=P["W"])
    h.polygon([(62, 30), (64, 23), (64, 36), (60, 40), (61, 34)], fill=P["F"])
    h.polygon([(66, 32), (69, 29), (66, 38), (62, 34)], fill=P["F"])
    h.arc((30, 60, 90, 96), 35, 145, fill=P["c"], width=2)
    h.polygon([(40, 88), (46, 94), (44, 88)], fill=P["c"])
    h.ellipse((45, 78, 75, 96), fill=P["W"])
    h.ellipse((50, 90, 70, 97), fill=P["w"])
    h.polygon(star_poly(82, 45, 9, 4), fill=P["K"])
    h.polygon(star_poly(82, 45, 6.5, 2.8), fill=P["Y"])
    h.ellipse((80, 43, 84, 47), fill=P["N"])

    for cx, sign in ((44, -1), (76, 1)):
        if not blink:
            h.ellipse((cx - 12, 56, cx + 12, 82), fill=P["K"])
            h.ellipse((cx - 9, 58, cx + 10, 80), fill=P["H"])
            h.ellipse((cx - 7, 59, cx + 7, 80), fill=P["D"])
            h.ellipse((cx - 6, 61, cx + 6, 79), fill=P["G"])
            h.ellipse((cx - 6, 68, cx + 6, 80), fill=P["E"])
            h.ellipse((cx - 3, 62, cx + 3, 76), fill=P["P"])
            h.chord((cx - 9, 57, cx + 9, 72), 180, 360, fill=P["D"])
            h.chord((cx - 9, 57, cx + 9, 69), 180, 360, fill=P["G"])
            h.ellipse((cx - 5, 60, cx + 1, 67), fill=P["H"])
            h.ellipse((cx + 2, 71, cx + 5, 74), fill=P["H"])
            h.ellipse((cx - 4, 73, cx - 2, 75), fill=P["L"])
            h.arc((cx - 12, 53, cx + 12, 80), 190, 350, fill=P["K"], width=3)
            out = cx - 12 if sign < 0 else cx + 12
            dirx = -1 if sign < 0 else 1
            h.line((out, 62, out + dirx * 4, 59), fill=P["K"], width=2)
            h.line((out, 66, out + dirx * 3, 65), fill=P["K"], width=2)
            h.arc((cx - 10, 58, cx + 10, 82), 20, 150, fill=P["k"], width=1)
        else:
            h.arc((cx - 11, 60, cx + 11, 78), 10, 170, fill=P["K"], width=3)
            h.line((cx - 11, 69, cx - 14, 66), fill=P["K"], width=2)
            h.line((cx + 11, 69, cx + 14, 66), fill=P["K"], width=2)
            h.arc((cx - 8, 68, cx + 8, 80), 20, 160, fill=P["c"], width=1)
    h.line((36, 52, 48, 50), fill=P["f"], width=2)
    h.line((84, 52, 72, 50), fill=P["f"], width=2)
    for bx in (33, 87):
        h.ellipse((bx - 6, 80, bx + 6, 87), fill=P["B"])
        h.line((bx - 4, 82, bx - 2, 82), fill=P["W"], width=1)
        h.line((bx, 84, bx + 2, 84), fill=P["W"], width=1)
        h.line((bx + 3, 82, bx + 5, 82), fill=P["W"], width=1)
    h.polygon([(57, 80), (63, 80), (60, 84)], fill=P["M"])
    h.ellipse((58, 79, 60, 81), fill=P["W"])
    h.arc((54, 83, 60, 89), 0, 150, fill=P["M"], width=2)
    h.arc((60, 83, 66, 89), 30, 180, fill=P["M"], width=2)
    h.line((60, 84, 60, 86), fill=P["M"], width=1)
    img.alpha_composite(hd)

    d = ImageDraw.Draw(img)
    d.ellipse((33, 91, 47, 104), fill=P["K"])
    d.ellipse((35, 92, 45, 101), fill=P["S"])
    d.ellipse((37, 93, 42, 97), fill=P["L"])
    d.ellipse((52, 94, 68, 112), fill=P["K"])
    d.ellipse((54, 95, 66, 109), fill=P["Y"])
    d.ellipse((56, 97, 64, 107), fill=P["S"])
    d.polygon(star_poly(60, 102, 4.5, 2), fill=P["N"])
    if shine:
        d.line((56, 96, 60, 100), fill=P["H"], width=1)
        d.line((60, 100, 64, 96), fill=P["H"], width=1)
    if leash:
        d.ellipse((77, 94, 87, 104), fill=P["K"])
        d.ellipse((79, 96, 85, 102), fill=P["Y"])
        d.ellipse((81, 98, 83, 100), fill=P["K"])
        chain = [(88, 101), (93, 103), (98, 101), (103, 103), (108, 101), (113, 103)]
        for i in range(len(chain) - 1):
            d.line((chain[i][0], chain[i][1], chain[i + 1][0], chain[i + 1][1]), fill=P["K"], width=5)
        for i in range(len(chain) - 1):
            d.line((chain[i][0], chain[i][1], chain[i + 1][0], chain[i + 1][1]), fill=P["Y"], width=2)
        for xx, yy in chain[1::2]:
            d.rectangle((xx - 2, yy - 2, xx + 2, yy + 2), fill=P["K"])
            d.rectangle((xx - 1, yy - 1, xx + 1, yy + 1), fill=P["N"])
    for sx, sy, col, sz in [(16, 42, P["Y"], 6), (104, 34, P["L"], 5), (24, 112, P["L"], 4), (100, 126, P["Y"], 5), (12, 88, P["E"], 4)]:
        d.polygon(star_poly(sx, sy, sz, sz * 0.35), fill=P["K"])
        d.polygon(star_poly(sx, sy, sz - 1.5, sz * 0.35 - 0.5), fill=col)
    if scale != 1:
        img = img.resize((int(S[0] * scale), int(S[1] * scale)), Image.NEAREST)
    return img


def mini_mascot(height=72, blink=False, tail_lift=0, leash=False):
    base = draw_mascot(blink=blink, tail_lift=tail_lift, leash=leash)
    scale = height / base.height
    w = max(1, round(base.width * scale))
    return base.resize((w, height), Image.NEAREST)
