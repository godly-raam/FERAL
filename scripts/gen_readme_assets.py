#!/usr/bin/env python3
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
REPORTS = ROOT / "benchmarks" / "reports"
FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"

PIXEL_FONT = {
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "2": ["01110", "10001", "00001", "00010", "00100", "01000", "11111"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "6": ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
}

PALETTES = {
    "dark": {
        "bg": "#0d1117",
        "panel": "#0b0e11",
        "panel_alt": "#111820",
        "text": "#e6edf3",
        "ice": "#c9d1d9",
        "muted": "#8b949e",
        "dim": "#6e7781",
        "glyph_a": "#1f2933",
        "glyph_b": "#2b3847",
        "wire": "#24303d",
        "border": "#2b3847",
        "emerald": "#3fb950",
        "amber": "#f0883e",
        "crimson": "#f85149",
        "slate": "#6e7781",
        "track": "#1b2430",
        "pill": "#111820",
        "grid": "#151d28",
        "cat": "#e6edf3",
        "cat_dark": "#7d8794",
        "eye": "#3fb950",
        "pupil": "#0a0e14",
    },
    "light": {
        "bg": "#ffffff",
        "panel": "#f6f8fa",
        "panel_alt": "#eef2f6",
        "text": "#1f2328",
        "ice": "#24292f",
        "muted": "#57606a",
        "dim": "#6e7781",
        "glyph_a": "#e6e9ee",
        "glyph_b": "#d8dee4",
        "wire": "#d8dee4",
        "border": "#d0d7de",
        "emerald": "#1a7f37",
        "amber": "#bc4c00",
        "crimson": "#cf222e",
        "slate": "#8c959f",
        "track": "#eaeef2",
        "pill": "#f6f8fa",
        "grid": "#e7ecf2",
        "cat": "#24292f",
        "cat_dark": "#9aa4b0",
        "eye": "#1a7f37",
        "pupil": "#ffffff",
    },
}


def esc(value):
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def metric(text, key):
    pattern = r"\|\s*" + re.escape(key) + r"\s*\|\s*([^|\n]+?)\s*\|"
    match = re.search(pattern, text)
    return match.group(1).strip() if match else None


def generated_date(text):
    match = re.search(r"- Generated:\s*(\d{4}-\d{2}-\d{2})", text)
    return match.group(1) if match else "unknown"


def load_report(filename, label, kind):
    text = (REPORTS / filename).read_text(encoding="utf-8")
    wall_raw = metric(text, "wall clock") or "0"
    wall_match = re.search(r"(\d+(?:\.\d+)?)\s*s", wall_raw)
    wall = float(wall_match.group(1)) if wall_match else 0.0
    confirmed = int(metric(text, "confirmed findings") or 0)
    rejected = int(metric(text, "rejected candidates") or 0)
    likely = int(metric(text, "likely findings") or 0)
    precision = metric(text, "precision") or "n/a"
    total_tokens = metric(text, "total tokens") or "0"
    tokens_per = metric(text, "tokens per confirmed finding") or "n/a"
    model = metric(text, "model") or "(provider default)"
    provider = metric(text, "provider") or ""
    planner_line = next(
        (line for line in text.splitlines() if line.startswith("- Planner:")), ""
    )
    mock = "mock" in planner_line.lower()
    replay = "replay" in provider.lower()
    mode = "REPLAY" if replay else ("MOCK" if mock else "LIVE")
    if kind == "juice":
        sub = f"{model} · live Ollama · {generated_date(text)}"
    elif kind == "crapi":
        sub = f"llm + replay · MatrixSweep · {generated_date(text)}"
    else:
        sub = f"mock planner · {likely} likely · {generated_date(text)}"
    return {
        "label": label,
        "mode": mode,
        "sub": sub,
        "file": filename,
        "wall": wall,
        "wall_label": f"{wall_raw}",
        "confirmed": confirmed,
        "rejected": rejected,
        "likely": likely,
        "precision": precision,
        "precision_value": float(precision.rstrip("%")) if precision.endswith("%") else None,
        "total_tokens": total_tokens,
        "tokens_per": tokens_per,
    }


def workspace_stats():
    cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    members_block = re.search(r"members\s*=\s*\[(.*?)\]", cargo, re.S)
    crate_count = len(re.findall(r'"[^"]+"', members_block.group(1))) if members_block else 0
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=ROOT,
        )
    )
    workspace = set(metadata["workspace_members"])
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root = next(p["id"] for p in metadata["packages"] if p["name"] == "harness-cli")
    seen = set()
    stack = [root]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes[current]["deps"]:
            stack.append(dep["pkg"])
    third_party = len([item for item in seen if item not in workspace])
    ratchet = json.loads((ROOT / ".comment-ratchet.json").read_text(encoding="utf-8"))
    comments = sum(ratchet.get("files", {}).values())
    ui_bytes = (ROOT / "crates" / "api" / "src" / "flow_ui.html").stat().st_size
    ui_kb = f"{int(ui_bytes / 100) / 10:.1f} KB"
    return {
        "crates": crate_count,
        "deps": third_party,
        "comments": comments,
        "ui_kb": ui_kb,
        "ui_bytes": ui_bytes,
    }


def ascii_lines(width, height, seed, palette, step=17):
    glyphs = list("01/\\│─·░")
    hex_bits = ["7f", "a1", "3c", "e9", "0x4d", "ff", "2b", "9a", "d0", "6e"]
    cols = width // 9 + 2
    rows = height // step + 1
    lines = []
    value = seed
    for row in range(rows):
        chunks = []
        for col in range(cols):
            value = (value * 1103515245 + 12345) & 0x7FFFFFFF
            selector = (value >> 8) % 100
            if selector < 48:
                chunks.append(" ")
            elif selector < 80:
                chunks.append(glyphs[(value >> 16) % len(glyphs)])
            elif selector < 91:
                chunks.append("  ")
            else:
                chunks.append(hex_bits[(value >> 4) % len(hex_bits)] + " ")
        line = "".join(chunks).rstrip()
        fill = palette["glyph_a"] if row % 2 == 0 else palette["glyph_b"]
        y = row * step + 13
        lines.append(
            f'<text x="0" y="{y}" font-family="{FONT}" font-size="11" '
            f'letter-spacing="0.2" fill="{fill}">{esc(line)}</text>'
        )
    return "\n".join(lines)


def wire_layer(palette):
    paths = [
        ("M 28 54 L 112 54 L 132 74 L 196 74", 0.42),
        ("M 760 48 L 842 48 L 864 70 L 932 70", 0.42),
        ("M 44 224 L 116 224 L 138 204 L 208 204", 0.34),
        ("M 742 206 L 814 206 L 840 230 L 934 230", 0.34),
        ("M 208 168 L 256 140 L 328 140", 0.28),
        ("M 628 140 L 690 112 L 752 112", 0.28),
    ]
    parts = []
    for path, opacity in paths:
        parts.append(
            f'<path d="{path}" fill="none" stroke="{palette["wire"]}" '
            f'stroke-width="1" opacity="{opacity}"/>'
        )
    nodes = [(112, 54), (196, 74), (842, 48), (932, 70), (138, 204), (208, 204), (840, 230), (934, 230), (256, 140), (328, 140), (690, 112), (752, 112)]
    for x, y in nodes:
        parts.append(
            f'<rect x="{x - 2}" y="{y - 2}" width="4" height="4" fill="{palette["wire"]}" opacity="0.5"/>'
        )
    return "\n".join(parts)


def backdrop(width, height, seed, palette):
    return "\n".join(
        [
            f'<rect width="{width}" height="{height}" fill="{palette["bg"]}"/>',
            f'<g opacity="0.78">\n{ascii_lines(width, height, seed, palette)}\n</g>',
            wire_layer(palette),
            f'<rect width="{width}" height="{height}" fill="url(#vignette)"/>',
        ]
    )


def gradient_defs(palette):
    return (
        "<defs>\n"
        f'<radialGradient id="vignette" cx="50%" cy="50%" r="76%">'
        f'<stop offset="0%" stop-color="{palette["bg"]}" stop-opacity="0"/>'
        f'<stop offset="62%" stop-color="{palette["bg"]}" stop-opacity="0.18"/>'
        f'<stop offset="100%" stop-color="{palette["bg"]}" stop-opacity="1"/>'
        "</radialGradient>\n"
        "</defs>"
    )


def svg_open(width, height):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">'
    )


CAT_ROWS = [
    "..XX.............XX..",
    "..XXX...........XXX..",
    "..XXXX.........XXXX..",
    "..XXXXXXXXXXXXXXXXX..",
    "..XXXXXXXXXXXXXXXXX..",
    "..XXXXXXXXXXXXXXXXX..",
    "..XXXXXXXXXXXXXXXXX..",
    "..XXXXXXXXXXXXXXXXX..",
    "..XXXXXXXXXXXXXXXXX..",
    "...XXXXXXXXXXXXXXX...",
    "....XXXXXXXXXXXXX....",
    ".....XXXXXXXXXXX.....",
    ".....XXXXXXXXXXX.....",
    ".....XXXXXXXXXXX.....",
    ".....XXXXXXXXXXX.....",
    "....XXXXXXXXXXXXX....",
    "....XXXXXXXXXXXXX....",
    "...XXXXXXXXXXXXXXX...",
    "...XXXXXXXXXXXXXXX...",
    "..XXXXXXXXXXXXXXXXX..",
    "...XXX..XXXXX..XXX...",
]


def pixel_word(word, x0, y0, pitch, block, color, accents):
    parts = []
    total_cols = len(word) * 5 + (len(word) - 1)
    accent_colors = accents
    accent_index = 0
    for char_index, char in enumerate(word):
        bitmap = PIXEL_FONT[char]
        col_offset = char_index * 6
        for row, bits in enumerate(bitmap):
            for col, bit in enumerate(bits):
                if bit != "1":
                    continue
                x = x0 + (col_offset + col) * pitch
                y = y0 + row * pitch
                fill = color
                if row == 0 and (col_offset + col) % 7 == 3:
                    fill = accent_colors[accent_index % len(accent_colors)]
                    accent_index += 1
                parts.append(
                    f'<rect x="{x}" y="{y}" width="{block}" height="{block}" fill="{fill}"/>'
                )
    width = total_cols * pitch - (pitch - block)
    height = 7 * pitch - (pitch - block)
    return "\n".join(parts), width, height


MASCOT_ROWS = [
    "..............................................",
    "........K............................K........",
    ".......KFK...........K...K..........KFK.......",
    ".......KHHK.........KFK.KFK........KFFK.......",
    ".......KFRFK........KFFKFFK.......KFRFK.......",
    "......KFFRRFK....KKKKFFFFFKK.....KFRRFFK......",
    "......KHHRRHK..KKHHFHHHHFHHHKK..KFFRRFFK......",
    "......KFRRRRFKKHHHFHHHHFHHHHFHK.KFRRRFFK......",
    ".....KFFRRRRFFFFFFFFFFFFFFFFFFFKFFRRRRFFK.....",
    ".....KHHRRRRRHFFFFFFFFFFFFFFFFFFFRRRRRFFK.....",
    ".....KFFRRRRRFFFFFFFFFFFFFFFFFFFRRRRRRFFK.....",
    "....KFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFK....",
    "....KFFFFFFFFSSFFFFFFFFFFFFFFFSSFFFFFFFFFK....",
    "....KFFFKKFFFKKKKKFFFFFFFFFKKKKKFFFKKFFFFK....",
    ".....KKK.KFFKKEEEKKFFFFFFFKKEEEKKFFK.KKKK.....",
    ".........KFFKWEPEEKFFFFFFFKWEPEEKFFK..........",
    ".......KKFFFKEPPPEKFFFFFFFKEPPPEKFFFKK........",
    ".....KKFFFFKEEPPPEEKCCCCCKEEPPPEEKFFFFKK......",
    "..KKKFFFFFFFKEPPPEKCCCCCCCKEPPPEKFFFFFFFKK....",
    ".KFFFFFFFFFFKEEPEGKCCCCCCCKEEPEGKFFFFFFFFFK...",
    "..KKKKFFFFFFKKEEEKKCCCCCCCKKEEEKKFFFFFKKKK....",
    "......KKKKKFFKKKKKCCCNNNCCCKKKKKFFKKKKKKK.....",
    "......KKKFSSRFFCCCCCCCNCCCCCCCFFSSSFKKKFCKKK..",
    "...KKKFKFFSSFFFCCCCCCMCMCCCCCCFFSSSFFFFKCCCCK.",
    "..KFFFKFFFSSKKSSCCCCCCMCCCCCCSSKKSSFFFFFKCCCCK",
    "...KKKKKKKKK..KFCCCCCCCCCCCCCFK..KKKKFFFCCCCCF",
    "..............TFFFCCCCCCCCCFFFT......KFFCCCCCF",
    "............TTTTTTTTTTTTTTTTTTTTT.....KFFFFFFF",
    "...........KTTTTTTTTTTTTTTTTTTTTTK....KFFFHHHH",
    "...........KTTFFCCCCCbBBCCCCFFFTTK....KFFFHHHH",
    "...........KSSFFCCCCCBVBCFCCFFFSSK..KKKFFFHHHH",
    "..........KSSSFFFCCFCBBBCFFFFFFSSSKKFFFFFFFFFF",
    "..........KSSSHFFCFFCCCCCFFFFFSSSSFFSSSSSSSSSK",
    "..........KSSSFFFFFFCCFCCFFFFFFSSSFFSSSSSSSSSS",
    "..........KSSSFFFFHFCFFFCFSFFFFSSSFFFFFFFFFFFK",
    "..........KSSSFHFFFFCFFFFFFFFFFSSSFFFFFFFFFFFK",
    "...........KSSFFFFFFFFFFFFFFFSFSSSFFFFFFFFFFK.",
    "...........KSSFFFFFFFFFFFFFFFFFSSSSSSSSSSSSK..",
    "............KSFFFFFFFFFFFFFFFFFSSSSSSSSSSSK...",
    "............KSFFFFFFFFFFFFFFFFFSSSFFFFFFFK....",
    "...........KFFCCCCCFFFFFFFCCCCCFFFFFFFFKK.....",
    "............KFCCCCCFFFFFFFCCCCCFKFFFFFK.......",
]

MASCOT_COLORS = {
    "K": "#1a110a",
    "F": "#d97a2b",
    "H": "#f5a65e",
    "S": "#a15219",
    "C": "#fff0d4",
    "R": "#e88a8a",
    "E": "#3fb950",
    "G": "#8be09a",
    "P": "#12181f",
    "W": "#ffffff",
    "N": "#2c1c12",
    "M": "#4a2c1d",
    "T": "#f2b632",
    "B": "#f7cf5e",
    "b": "#c99a2e",
    "V": "#3fb950",
}

MINI_MASCOT = [
    "K.........K",
    "KK.......KK",
    "KFFFFFFFFFK",
    "KFEFFFFFEFK",
    "KFFFFFFFFFK",
    "KFFCCCCCFFK",
    "KFFCNCNCFFK",
    ".KFFFFFFFK.",
]


def svg_runs(rows, x0, y0, cell, colors):
    parts = []
    for r, row in enumerate(rows):
        c = 0
        while c < len(row):
            ch = row[c]
            if ch == ".":
                c += 1
                continue
            run = 1
            while c + run < len(row) and row[c + run] == ch:
                run += 1
            if ch in colors:
                parts.append(
                    f'<rect x="{x0 + c * cell}" y="{y0 + r * cell}" '
                    f'width="{run * cell}" height="{cell}" fill="{colors[ch]}"/>'
                )
            c += run
    return "\n".join(parts)


def pixel_corners(width, height, color, accent, inset=10, arm=20, thick=3):
    parts = []
    for left in (True, False):
        for top in (True, False):
            hx = inset if left else width - inset - arm
            hy = inset if top else height - inset - thick
            parts.append(f'<rect x="{hx}" y="{hy}" width="{arm}" height="{thick}" fill="{color}"/>')
            vx = inset if left else width - inset - thick
            vy = inset if top else height - inset - arm
            parts.append(f'<rect x="{vx}" y="{vy}" width="{thick}" height="{arm}" fill="{color}"/>')
            ax = inset + 5 if left else width - inset - 9
            ay = inset + 5 if top else height - inset - 9
            parts.append(f'<rect x="{ax}" y="{ay}" width="4" height="4" fill="{accent}"/>')
    return "\n".join(parts)


def pixel_ring(cx, cy, radius, cell, color, opacity, dashed=False):
    parts = []
    limit = int(radius) + 2
    for gy in range(-limit, limit + 1):
        for gx in range(-limit, limit + 1):
            dist = (gx * gx + gy * gy) ** 0.5
            if abs(dist - radius) > 0.55:
                continue
            if dashed and ((gx + gy) % 4) >= 2:
                continue
            parts.append(
                f'<rect x="{cx + gx * cell - cell // 2}" y="{cy + gy * cell - cell // 2}" '
                f'width="{cell}" height="{cell}" fill="{color}" opacity="{opacity}"/>'
            )
    return "\n".join(parts)


def sparkle(cx, cy, size, color, delay):
    cells = [(0, 0), (0, -1), (0, 1), (-1, 0), (1, 0)]
    parts = []
    for dx, dy in cells:
        parts.append(
            f'<rect x="{cx + dx * (size + 2) - size // 2}" y="{cy + dy * (size + 2) - size // 2}" '
            f'width="{size}" height="{size}" fill="{color}"/>'
        )
    body = "\n".join(parts)
    return (
        f'<g opacity="0"><animate attributeName="opacity" values="0;1;0;0" '
        f'keyTimes="0;0.35;0.7;1" dur="3.6s" begin="{delay}" repeatCount="indefinite"/>\n{body}</g>'
    )


def panel_path(x, y, w, h, cut=6):
    return (
        f"M {x + cut} {y} H {x + w - cut} L {x + w} {y + cut} V {y + h - cut} "
        f"L {x + w - cut} {y + h} H {x + cut} L {x} {y + h - cut} V {y + cut} Z"
    )


def hero_svg(theme, stats):
    p = PALETTES[theme]
    W, H = 960, 340
    emerald = p["emerald"]
    amber = p["amber"]
    crimson = p["crimson"]

    word = "FERAL"
    pitch, block = 13, 11
    wx, wy = 350, 74
    accents = [amber, emerald, amber, crimson, emerald]
    word_blocks = []
    for ci, ch in enumerate(word):
        for r, bits in enumerate(PIXEL_FONT[ch]):
            for c, bit in enumerate(bits):
                if bit != "1":
                    continue
                gx = ci * 6 + c
                fill = accents[ci] if (r == 0 and c == 0) else p["text"]
                word_blocks.append((wx + gx * pitch, wy + r * pitch, fill))
    shape = "\n".join(
        f'<rect x="{x}" y="{y}" width="{block}" height="{block}" fill="{fill}"/>'
        for x, y, fill in word_blocks
    )
    mask_shape = "\n".join(
        f'<rect x="{x}" y="{y}" width="{block}" height="{block}" fill="#fff"/>'
        for x, y, _ in word_blocks
    )
    word_h = 7 * pitch - (pitch - block)

    defs = (
        "<defs>\n"
        f'<pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">'
        f'<path d="M 32 0 L 0 0 0 32" fill="none" stroke="{p["grid"]}" stroke-width="1"/></pattern>\n'
        f'<radialGradient id="glow" cx="40%" cy="48%" r="62%">'
        f'<stop offset="0%" stop-color="{emerald}" stop-opacity="{0.16 if theme == "dark" else 0.09}"/>'
        f'<stop offset="100%" stop-color="{emerald}" stop-opacity="0"/></radialGradient>\n'
        f'<linearGradient id="sweep" x1="0" x2="1">'
        f'<stop offset="0%" stop-color="#ffffff" stop-opacity="0"/>'
        f'<stop offset="50%" stop-color="#ffffff" stop-opacity="{0.07 if theme == "dark" else 0.05}"/>'
        f'<stop offset="100%" stop-color="#ffffff" stop-opacity="0"/></linearGradient>\n'
        f'<mask id="wm">{mask_shape}</mask>\n'
        "</defs>"
    )

    parts = [svg_open(W, H), defs]
    parts.append(f'<rect width="{W}" height="{H}" fill="{p["bg"]}"/>')
    parts.append(f'<rect width="{W}" height="{H}" fill="url(#grid)" opacity="0.55"/>')
    parts.append(f'<rect width="{W}" height="{H}" fill="url(#glow)"/>')
    parts.append(
        f'<g transform="skewX(-18)"><rect x="-260" y="-10" width="120" height="{H + 40}" fill="url(#sweep)">'
        f'<animate attributeName="x" values="-300;1200" dur="7.5s" repeatCount="indefinite"/></rect></g>'
    )
    parts.append(pixel_corners(W, H, p["border"], emerald, inset=10, arm=20, thick=3))

    cx, cy = 152, 154
    parts.append(pixel_ring(cx, cy, 21, 6, p["border"], 0.7))
    parts.append(pixel_ring(cx, cy, 18, 6, amber, 0.3, dashed=True))
    for mx, my, fill in [
        (cx, cy - 126, emerald),
        (cx, cy + 126, emerald),
        (cx - 126, cy, amber),
        (cx + 126, cy, amber),
    ]:
        parts.append(
            f'<rect x="{mx - 3}" y="{my - 3}" width="6" height="6" fill="{fill}" opacity="0.85"/>'
        )

    leash = "M 94 196 L 94 206 L 68 206 L 68 222 L 44 222 L 44 238 L 18 238 L 18 242"
    parts.append(
        f'<path d="{leash}" fill="none" stroke="{amber}" stroke-width="2.5" '
        f'stroke-linejoin="miter" stroke-linecap="square"/>'
    )
    parts.append(f'<rect x="4" y="302" width="28" height="6" fill="{p["cat_dark"]}"/>')
    parts.append(f'<rect x="7" y="290" width="22" height="4" fill="{p["border"]}"/>')
    parts.append(f'<rect x="12" y="242" width="6" height="64" fill="{p["cat_dark"]}"/>')
    parts.append(
        f'<rect x="8" y="236" width="14" height="12" fill="{amber}"/>'
        f'<rect x="11" y="239" width="8" height="6" fill="{p["panel"]}"/>'
    )

    mascot = svg_runs(MASCOT_ROWS, 14, 26, 6, MASCOT_COLORS)
    parts.append(
        '<g><animateTransform attributeName="transform" type="translate" '
        'values="0 0;0 -3;0 0" dur="4.6s" repeatCount="indefinite"/>'
        f'{mascot}</g>'
    )
    for sx, sy, sz, col, delay in [
        (262, 54, 4, amber, "0s"),
        (42, 94, 4, emerald, "0.7s"),
        (278, 226, 4, amber, "1.3s"),
        (38, 194, 4, emerald, "2.1s"),
    ]:
        parts.append(sparkle(sx, sy, sz, col, delay))

    parts.append(
        f'<rect x="76" y="318" width="4" height="4" fill="{amber}"/>'
        f'<rect x="224" y="318" width="4" height="4" fill="{emerald}"/>'
    )
    parts.append(
        f'<text x="150" y="322" text-anchor="middle" font-family="{FONT}" font-size="9.5" '
        f'letter-spacing="1.6" fill="{p["muted"]}">ON A SCOPE LEASH</text>'
    )

    parts.append(f'<rect x="350" y="49" width="4" height="4" fill="{emerald}"/>')
    parts.append(
        f'<text x="362" y="58" font-family="{FONT}" font-size="10" letter-spacing="2" '
        f'fill="{p["muted"]}">SCOPE-BOUND VERIFICATION HARNESS</text>'
    )
    parts.append(shape)
    parts.append(
        f'<g mask="url(#wm)"><rect x="330" y="{wy}" width="28" height="{word_h}" fill="#ffffff" opacity="0.5">'
        f'<animate attributeName="x" values="330;745" dur="3.8s" begin="1.4s" repeatCount="indefinite"/></rect></g>'
    )
    parts.append(
        f'<text x="350" y="192" font-family="{FONT}" font-size="10.5" letter-spacing="1.5" '
        f'fill="{p["muted"]}">CANDIDATES IN. PROOF OR REASON OUT.</text>'
    )

    nodes = [360, 520, 680, 850]
    labels = ["SCOPE", "HUNT", "REPLAY", "PROOF OR REASON"]
    parts.append(
        f'<line x1="360" y1="224" x2="850" y2="224" stroke="{p["border"]}" stroke-width="1" stroke-dasharray="3 4"/>'
    )
    pulses = [
        "0;0.02;0.18;0.28;1;emerald",
        "0;0.30;0.34;0.46;1;emerald",
        "0;0.54;0.58;0.70;1;emerald",
        "0;0.80;0.86;0.94;1;mixed",
    ]
    for cx2, label, spec in zip(nodes, labels, pulses):
        t0, t1, t2, t3, _, mode = spec.split(";")
        if mode == "mixed":
            values = f"{p['track']};{emerald};{amber};{p['track']};{p['track']}"
        else:
            values = f"{p['track']};{emerald};{emerald};{p['track']};{p['track']}"
        parts.append(
            f'<rect x="{cx2 - 6}" y="218" width="12" height="12" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>'
            f'<rect x="{cx2 - 3}" y="221" width="6" height="6" fill="{p["track"]}">'
            f'<animate attributeName="fill" values="{values}" keyTimes="{t0};{t1};{t2};{t3};1" '
            f'dur="6s" repeatCount="indefinite"/></rect>'
            f'<text x="{cx2}" y="249" text-anchor="middle" font-family="{FONT}" font-size="9" '
            f'letter-spacing="1" fill="{p["muted"]}">{label}</text>'
        )
    parts.append(
        f'<rect x="357" y="221" width="6" height="6" fill="{emerald}">'
        f'<animate attributeName="x" values="357;517;677;847" keyTimes="0;0.28;0.52;0.76" '
        f'calcMode="discrete" dur="6s" repeatCount="indefinite"/>'
        f'<animate attributeName="opacity" values="1;1;0;0;1" keyTimes="0;0.82;0.90;0.98;1" '
        f'dur="6s" repeatCount="indefinite"/></rect>'
    )

    badge = f"{stats['crates']} CRATES · ZERO UNSAFE · ONE BINARY · LIVE-VERIFIED RUNS"
    bx, by, bw, bh = 350, 280, 500, 32
    parts.append(
        f'<path d="{panel_path(bx, by, bw, bh, 4)}" fill="{p["pill"]}" stroke="{p["border"]}" stroke-width="2"/>'
        f'<rect x="{bx + 6}" y="{by + 7}" width="4" height="18" fill="{emerald}"/>'
        f'<rect x="{bx + bw - 10}" y="{by + 7}" width="4" height="18" fill="{amber}"/>'
        f'<text x="{bx + bw // 2}" y="{by + 20}" text-anchor="middle" font-family="{FONT}" '
        f'font-size="11.5" font-weight="700" letter-spacing="1" fill="{p["text"]}">{esc(badge)}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def flow_svg(theme):
    p = PALETTES[theme]
    W, H = 960, 282
    emerald, amber, crimson = p["emerald"], p["amber"], p["crimson"]
    cards = [
        (24, "SCOPE", "Rust policy checks run first.", "targets · windows · classes"),
        (260, "HUNT", "Planner, scanner, SARIF,", "or MCP sends candidates."),
        (496, "REPLAY", "Fresh container per candidate.", "Roles and negative controls."),
        (732, "PROOF OR REASON", "No proof, no confirmation.", "Receipt is tamper-evident."),
    ]
    windows = [(0.20, 0.36), (0.44, 0.60), (0.68, 0.84), (0.86, 0.99)]
    defs = (
        "<defs>"
        f'<pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">'
        f'<path d="M 32 0 L 0 0 0 32" fill="none" stroke="{p["grid"]}" stroke-width="1"/></pattern>'
        "</defs>"
    )
    parts = [
        svg_open(W, H),
        defs,
        f'<rect width="{W}" height="{H}" fill="{p["bg"]}"/>',
        f'<rect width="{W}" height="{H}" fill="url(#grid)" opacity="0.55"/>',
        f'<line x1="34" y1="30" x2="926" y2="30" stroke="{p["border"]}" stroke-width="1" stroke-dasharray="4 4"/>',
    ]
    parts.append(
        f'<g opacity="1"><animateTransform attributeName="transform" type="translate" '
        f'values="117 13;353 13;589 13;825 13" keyTimes="0;0.20;0.44;0.68" calcMode="discrete" '
        f'dur="8s" repeatCount="indefinite"/>'
        f'{svg_runs(MINI_MASCOT, 0, 0, 2, MASCOT_COLORS)}</g>'
    )
    for index, (x, title, line1, line2) in enumerate(cards):
        parts.append(
            f'<path d="{panel_path(x, 48, 208, 194, 6)}" fill="{p["panel"]}" '
            f'stroke="{p["border"]}" stroke-width="2"/>'
            f'<rect x="{x + 16}" y="60" width="5" height="5" fill="{emerald}"/>'
            f'<rect x="{x + 24}" y="60" width="5" height="5" fill="{amber}"/>'
            f'<rect x="{x + 32}" y="60" width="5" height="5" fill="{crimson}"/>'
            f'<text x="{x + 16}" y="82" font-family="{FONT}" font-size="12" font-weight="700" '
            f'letter-spacing="1.4" fill="{p["text"]}">{title}</text>'
            f'<text x="{x + 192}" y="82" text-anchor="end" font-family="{FONT}" font-size="9" '
            f'letter-spacing="1" fill="{p["dim"]}">0{index + 1}</text>'
            f'<line x1="{x + 16}" y1="92" x2="{x + 192}" y2="92" stroke="{p["border"]}" stroke-width="1" stroke-dasharray="2 3"/>'
            f'<line x1="{x + 16}" y1="188" x2="{x + 192}" y2="188" stroke="{p["border"]}" stroke-width="1"/>'
            f'<text x="{x + 16}" y="206" font-family="{FONT}" font-size="9.5" fill="{p["text"]}">{line1}</text>'
            f'<text x="{x + 16}" y="220" font-family="{FONT}" font-size="9.5" fill="{p["muted"]}">{line2}</text>'
        )
    for (x, _, _, _), (t0, t1) in zip(cards, windows):
        path = panel_path(x, 48, 208, 194, 6)
        parts.append(
            f'<path d="{path}" fill="{emerald}" opacity="0">'
            f'<animate attributeName="opacity" values="0;0;0.09;0.04;0" keyTimes="0;{t0};{t0 + 0.03:.2f};{t1 - 0.03:.2f};{t1}" '
            f'dur="8s" repeatCount="indefinite"/></path>'
            f'<path d="{path}" fill="none" stroke="{emerald}" stroke-width="2" opacity="0">'
            f'<animate attributeName="opacity" values="0;0;0.9;0;0" keyTimes="0;{t0};{t0 + 0.02:.2f};{t1};1" '
            f'dur="8s" repeatCount="indefinite"/></path>'
        )
    for cx in (246, 482, 718):
        parts.append(
            f'<rect x="{cx - 7}" y="136" width="5" height="5" fill="{p["border"]}"/>'
            f'<rect x="{cx - 2}" y="141" width="5" height="5" fill="{p["border"]}"/>'
            f'<rect x="{cx - 7}" y="146" width="5" height="5" fill="{p["border"]}"/>'
        )

    x = 24
    cx = x + 104
    for px in [cx - 46, cx - 3, cx + 40]:
        parts.append(f'<rect x="{px}" y="104" width="7" height="56" fill="{p["cat_dark"]}" opacity="0.75"/>')
    for py in [116, 136]:
        parts.append(f'<rect x="{cx - 58}" y="{py}" width="116" height="5" fill="{p["border"]}"/>')
    parts.append(f'<rect x="{cx - 23}" y="108" width="46" height="50" fill="{p["panel"]}"/>')
    parts.append(
        f'<path d="M {cx - 10} 130 L {cx - 10} 120 A 10 10 0 0 1 {cx + 10} 120 L {cx + 10} 130" '
        f'fill="none" stroke="{emerald}" stroke-width="2.5"/>'
        f'<rect x="{cx - 17}" y="130" width="34" height="26" fill="{p["panel_alt"]}" stroke="{emerald}" stroke-width="2"/>'
        f'<rect x="{cx - 2}" y="139" width="4" height="9" fill="{emerald}"/>'
    )

    x = 260
    cx = x + 104
    ys = [102, 128, 154]
    for i, y in enumerate(ys):
        parts.append(
            f'<rect x="{cx - 58}" y="{y}" width="116" height="22" fill="{p["panel_alt"]}" stroke="{p["border"]}" stroke-width="1"/>'
            f'<rect x="{cx - 46}" y="{y + 8}" width="6" height="6" fill="{[emerald, amber, p["slate"]][i]}"/>'
            f'<rect x="{cx - 32}" y="{y + 8}" width="{[62, 46, 54][i]}" height="6" fill="{p["border"]}"/>'
        )
    parts.append(
        f'<rect x="{cx - 58}" y="102" width="116" height="22" fill="none" stroke="{emerald}" stroke-width="1.5">'
        f'<animate attributeName="y" values="102;102;128;128;154;154;102;102" '
        f'keyTimes="0;0.20;0.26;0.44;0.50;0.68;0.74;1" dur="8s" repeatCount="indefinite"/></rect>'
    )

    x = 496
    cx = x + 104
    parts.append(
        f'<rect x="{cx - 62}" y="102" width="124" height="72" fill="{p["bg"]}" stroke="{p["border"]}" stroke-width="1"/>'
        f'<rect x="{cx - 62}" y="102" width="124" height="14" fill="{p["panel_alt"]}"/>'
        f'<rect x="{cx + 46}" y="106" width="5" height="5" fill="{crimson}"/>'
        f'<rect x="{cx + 36}" y="106" width="5" height="5" fill="{amber}"/>'
        f'<rect x="{cx + 26}" y="106" width="5" height="5" fill="{emerald}"/>'
    )
    for i, (ly, lw, fill, t0, t1) in enumerate(
        [(128, 94, emerald, 0.52, 0.66), (144, 70, p["muted"], 0.62, 0.74), (160, 84, amber, 0.72, 0.86)]
    ):
        parts.append(
            f'<rect x="{cx - 52}" y="{ly}" width="0" height="6" fill="{fill}">'
            f'<animate attributeName="width" values="0;0;{lw};{lw}" keyTimes="0;{t0};{t1};1" '
            f'dur="8s" repeatCount="indefinite"/></rect>'
        )

    x = 732
    cx = x + 104
    parts.append(
        f'<g opacity="0.95"><animate attributeName="opacity" values="0.95;0.95;1;1;0.95" '
        f'keyTimes="0;0.84;0.87;0.91;1" dur="8s" repeatCount="indefinite"/>'
        f'<rect x="{cx - 80}" y="98" width="160" height="40" fill="{p["panel_alt"]}" stroke="{emerald}" stroke-width="1"/>'
        f'<rect x="{cx - 80}" y="98" width="4" height="40" fill="{emerald}"/>'
        f'<path d="M {cx - 64} 118 L {cx - 58} 125 L {cx - 47} 110" fill="none" stroke="{emerald}" stroke-width="2.5"/>'
        f'<text x="{cx - 38}" y="116" font-family="{FONT}" font-size="11" font-weight="700" '
        f'letter-spacing="0.8" fill="{emerald}">CONFIRMED</text>'
        f'<text x="{cx - 38}" y="130" font-family="{FONT}" font-size="8.5" fill="{p["muted"]}">proof artifact sealed</text></g>'
    )
    parts.append(
        f'<g opacity="0.95"><animate attributeName="opacity" values="0.95;0.95;1;1;0.95" '
        f'keyTimes="0;0.90;0.92;0.95;1" dur="8s" repeatCount="indefinite"/>'
        f'<rect x="{cx - 80}" y="146" width="160" height="40" fill="{p["panel_alt"]}" stroke="{amber}" stroke-width="1"/>'
        f'<rect x="{cx - 80}" y="146" width="4" height="40" fill="{amber}"/>'
        f'<path d="M {cx - 64} 160 L {cx - 50} 174 M {cx - 50} 160 L {cx - 64} 174" '
        f'fill="none" stroke="{amber}" stroke-width="2.5"/>'
        f'<text x="{cx - 38}" y="164" font-family="{FONT}" font-size="11" font-weight="700" '
        f'letter-spacing="0.8" fill="{amber}">REJECTED</text>'
        f'<text x="{cx - 38}" y="178" font-family="{FONT}" font-size="8.5" fill="{p["muted"]}">reason in the ledger</text></g>'
    )
    parts.append(
        f'<path d="{panel_path(240, 252, 480, 22, 4)}" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="2"/>'
        f'<rect x="252" y="260" width="6" height="6" fill="{emerald}"/>'
        f'<rect x="702" y="260" width="6" height="6" fill="{amber}"/>'
        f'<text x="{W // 2}" y="267" text-anchor="middle" font-family="{FONT}" font-size="10" '
        f'letter-spacing="0.6" fill="{p["muted"]}">Every stage is enforced in Rust. Nothing skips the leash.</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def segmented_bar(x, y, width, height, segments, lit, palette, color):
    gap = 2
    seg_w = (width - gap * (segments - 1)) / segments
    parts = []
    for index in range(segments):
        fill = color if index < lit else palette["track"]
        sx = x + index * (seg_w + gap)
        parts.append(
            f'<rect x="{sx:.2f}" y="{y}" width="{seg_w:.2f}" height="{height}" fill="{fill}"/>'
        )
    return "\n".join(parts)


def metrics_svg(theme, rows, stats):
    palette = PALETTES[theme]
    width, height = 960, 260
    parts = [
        svg_open(width, height),
        gradient_defs(palette),
        backdrop(width, height, 88421, palette),
        pixel_corners(width, height, palette["border"], palette["emerald"], inset=6, arm=14, thick=3),
        svg_runs(MINI_MASCOT, 24, 11, 2, MASCOT_COLORS),
        f'<text x="56" y="27" font-family="{FONT}" font-size="12" font-weight="700" letter-spacing="1.4" fill="{palette["text"]}">FERAL // MEASURED VERIFICATION RUNS</text>',
        f'<rect x="632" y="18" width="7" height="7" fill="{palette["emerald"]}"/>',
        f'<text x="644" y="26" font-family="{FONT}" font-size="9" letter-spacing="0.6" fill="{palette["muted"]}">CONFIRMED</text>',
        f'<rect x="724" y="18" width="7" height="7" fill="{palette["amber"]}"/>',
        f'<text x="736" y="26" font-family="{FONT}" font-size="9" letter-spacing="0.6" fill="{palette["muted"]}">WALL / SPEED</text>',
        f'<rect x="840" y="18" width="7" height="7" fill="{palette["slate"]}"/>',
        f'<text x="852" y="26" font-family="{FONT}" font-size="9" letter-spacing="0.6" fill="{palette["muted"]}">REJECTED</text>',
        f'<text x="28" y="47" font-family="{FONT}" font-size="8.5" letter-spacing="1" fill="{palette["dim"]}">RUN</text>',
        f'<text x="210" y="47" font-family="{FONT}" font-size="8.5" letter-spacing="1" fill="{palette["dim"]}">WALL CLOCK</text>',
        f'<text x="392" y="47" font-family="{FONT}" font-size="8.5" letter-spacing="1" fill="{palette["dim"]}">CONFIRMED / REJECTED</text>',
        f'<text x="590" y="47" font-family="{FONT}" font-size="8.5" letter-spacing="1" fill="{palette["dim"]}">PRECISION</text>',
        f'<text x="744" y="47" font-family="{FONT}" font-size="8.5" letter-spacing="1" fill="{palette["dim"]}">TOKENS / CONFIRMED</text>',
        f'<line x1="24" y1="54" x2="936" y2="54" stroke="{palette["border"]}" stroke-width="1"/>',
    ]
    max_wall = max(row["wall"] for row in rows) or 1.0
    for index, row in enumerate(rows):
        y = 60 + index * 37
        if index % 2 == 0:
            parts.append(
                f'<rect x="20" y="{y - 3}" width="920" height="34" fill="{palette["panel"]}" opacity="0.74"/>'
            )
        parts.append(
            f'<text x="28" y="{y + 11}" font-family="{FONT}" font-size="11.5" font-weight="700" letter-spacing="0.5" fill="{palette["text"]}">{esc(row["label"])}</text>'
        )
        parts.append(
            f'<text x="28" y="{y + 25}" font-family="{FONT}" font-size="8.5" fill="{palette["muted"]}">{esc(row["sub"])}</text>'
        )
        parts.append(
            f'<text x="210" y="{y + 11}" font-family="{FONT}" font-size="12" font-weight="700" fill="{palette["amber"]}">{esc(row["wall_label"])}</text>'
        )
        lit = max(1, round(row["wall"] / max_wall * 12)) if row["wall"] > 0 else 0
        parts.append(segmented_bar(210, y + 19, 126, 7, 12, lit, palette, palette["amber"]))
        parts.append(
            f'<text x="392" y="{y + 11}" font-family="{FONT}" font-size="11.5" font-weight="700" fill="{palette["text"]}">{row["confirmed"]} / {row["rejected"]}</text>'
        )
        squares = []
        sx = 392
        for _ in range(row["confirmed"]):
            squares.append(
                f'<rect x="{sx}" y="{y + 18}" width="7" height="7" fill="{palette["emerald"]}"/>'
            )
            sx += 9
        if row["confirmed"] == 0:
            parts.append(
                f'<rect x="392" y="{y + 18}" width="7" height="7" fill="none" stroke="{palette["border"]}" stroke-width="1"/>'
            )
            sx += 9
        for _ in range(row["rejected"]):
            squares.append(
                f'<rect x="{sx}" y="{y + 18}" width="7" height="7" fill="{palette["slate"]}"/>'
            )
            sx += 9
        parts.append("\n".join(squares))
        parts.append(
            f'<text x="590" y="{y + 11}" font-family="{FONT}" font-size="11.5" font-weight="700" fill="{palette["emerald"] if row["precision_value"] == 100 else palette["text"]}">{esc(row["precision"])}</text>'
        )
        if row["precision_value"] is None:
            parts.append(segmented_bar(590, y + 19, 112, 7, 10, 0, palette, palette["emerald"]))
        else:
            p_lit = round(row["precision_value"] / 100 * 10)
            parts.append(segmented_bar(590, y + 19, 112, 7, 10, p_lit, palette, palette["emerald"]))
        token_label = "n/a" if row["tokens_per"] == "n/a" else f'{row["tokens_per"]} tok'
        parts.append(
            f'<text x="744" y="{y + 11}" font-family="{FONT}" font-size="11.5" font-weight="700" fill="{palette["text"]}">{esc(token_label)}</text>'
        )
        parts.append(
            f'<text x="744" y="{y + 25}" font-family="{FONT}" font-size="8.5" fill="{palette["muted"]}">{esc(row["total_tokens"])} total tokens</text>'
        )
    parts.append(
        f'<line x1="24" y1="176" x2="936" y2="176" stroke="{palette["border"]}" stroke-width="1"/>'
    )
    parts.append(
        f'<text x="28" y="192" font-family="{FONT}" font-size="8.5" letter-spacing="1.2" fill="{palette["dim"]}">ENGINEERING FOOTPRINT</text>'
    )
    stat_items = [
        (str(stats["crates"]), "WORKSPACE CRATES"),
        (str(stats["deps"]), "TRANSITIVE DEPS"),
        ("0", "UNSAFE CODE"),
        (str(stats["comments"]), "RATCHET COMMENT LINES"),
        (stats["ui_kb"], "EMBEDDED DAG UI"),
    ]
    for index, (value, label) in enumerate(stat_items):
        x = 28 + index * 186
        parts.append(
            f'<text x="{x}" y="219" font-family="{FONT}" font-size="17" font-weight="700" fill="{palette["text"]}">{esc(value)}</text>'
        )
        parts.append(
            f'<text x="{x}" y="236" font-family="{FONT}" font-size="8" letter-spacing="0.7" fill="{palette["muted"]}">{esc(label)}</text>'
        )
        if index < len(stat_items) - 1:
            parts.append(
                f'<rect x="{x + 166}" y="204" width="1" height="34" fill="{palette["border"]}"/>'
            )
    parts.append("</svg>")
    return "\n".join(parts)


def divider_svg():
    width, height = 960, 18
    line = "#8c959f"
    emerald = "#2da44e"
    amber = "#d97706"
    crimson = "#cf222e"
    parts = [
        svg_open(width, height),
        f'<rect x="24" y="8" width="430" height="2" fill="{line}" opacity="0.6"/>',
        f'<rect x="506" y="8" width="430" height="2" fill="{line}" opacity="0.6"/>',
        f'<rect x="110" y="6" width="6" height="6" fill="{emerald}" opacity="0.8"/>',
        f'<rect x="250" y="6" width="6" height="6" fill="{amber}" opacity="0.8"/>',
        f'<rect x="390" y="6" width="6" height="6" fill="{crimson}" opacity="0.75"/>',
        f'<rect x="564" y="6" width="6" height="6" fill="{emerald}" opacity="0.8"/>',
        f'<rect x="704" y="6" width="6" height="6" fill="{amber}" opacity="0.8"/>',
        f'<rect x="844" y="6" width="6" height="6" fill="{crimson}" opacity="0.75"/>',
        f'<rect x="450" y="6" width="4" height="4" fill="{emerald}"/>',
        f'<rect x="506" y="6" width="4" height="4" fill="{emerald}"/>',
        f'<rect x="466" y="6" width="4" height="5" fill="{amber}"/>',
        f'<rect x="475" y="2" width="4" height="5" fill="{amber}"/>',
        f'<rect x="484" y="2" width="4" height="5" fill="{amber}"/>',
        f'<rect x="493" y="6" width="4" height="5" fill="{amber}"/>',
        f'<rect x="475" y="9" width="12" height="7" fill="{amber}"/>',
        f'<rect x="473" y="11" width="16" height="3" fill="{amber}"/>',
        "</svg>",
    ]
    return "\n".join(parts)


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    stats = workspace_stats()
    rows = [
        load_report("juice-shop-live.md", "JUICE SHOP · LIVE", "juice"),
        load_report("crapi-live.md", "OWASP CRAPI · REPLAY", "crapi"),
        load_report("dvga-live.md", "DVGA · MOCK", "dvga"),
    ]
    outputs = {
        "feral-hero-dark.svg": hero_svg("dark", stats),
        "feral-hero-light.svg": hero_svg("light", stats),
        "feral-flow-dark.svg": flow_svg("dark"),
        "feral-flow-light.svg": flow_svg("light"),
        "feral-metrics-dark.svg": metrics_svg("dark", rows, stats),
        "feral-metrics-light.svg": metrics_svg("light", rows, stats),
        "feral-divider.svg": divider_svg(),
    }
    for name, content in outputs.items():
        (ASSETS / name).write_text(content + "\n", encoding="utf-8")
        print(f"wrote assets/{name}")


if __name__ == "__main__":
    main()
