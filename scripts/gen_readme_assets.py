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


def hero_svg(theme, stats):
    p = PALETTES[theme]
    W, H = 960, 304
    emerald = p["emerald"]
    amber = p["amber"]
    crimson = p["crimson"]

    word = "FERAL"
    pitch, block = 13, 11
    wx, wy = 350, 66
    accents = [emerald, amber, crimson, emerald, amber]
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
    animated_word = "\n".join(
        f'<rect x="{x}" y="{y}" width="{block}" height="{block}" fill="{fill}" opacity="0">'
        f'<animate attributeName="opacity" values="0;1" dur="0.35s" '
        f'begin="{0.7 + i * 0.012:.3f}s" fill="freeze"/></rect>'
        for i, (x, y, fill) in enumerate(word_blocks)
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

    x0, y0, cp = 74, 66, 7
    cat = []
    for r, row in enumerate(CAT_ROWS):
        for c, ch in enumerate(row):
            if ch == "X":
                cat.append(
                    f'<rect x="{x0 + c * cp}" y="{y0 + r * cp}" width="{cp}" height="{cp}" fill="{p["cat"]}"/>'
                )
    for dx, dy, w, h in [(56, 20, 5, 14), (72, 18, 5, 16), (88, 20, 5, 14)]:
        cat.append(
            f'<rect x="{x0 + dx}" y="{y0 + dy}" width="{w}" height="{h}" fill="{p["cat_dark"]}" opacity="0.55"/>'
        )
    for dx, dy, w, h in [(31, 88, 4, 16), (31, 112, 4, 12), (115, 88, 4, 16), (115, 112, 4, 12)]:
        cat.append(
            f'<rect x="{x0 + dx}" y="{y0 + dy}" width="{w}" height="{h}" fill="{p["cat_dark"]}" opacity="0.45"/>'
        )
    cat.append(
        f'<rect x="{x0 + 28}" y="{y0 + 70}" width="91" height="7" fill="{amber}"/>'
    )
    cat.append(
        f'<rect x="{x0 + 71}" y="{y0 + 74}" width="8" height="11" fill="{emerald}">'
        f'<animate attributeName="opacity" values="1;0.55;1" dur="2.4s" repeatCount="indefinite"/></rect>'
    )
    cat.append(
        f'<rect x="{x0 + 111}" y="{y0 + 130}" width="11" height="12" fill="{p["cat"]}"/>'
    )
    tail = (
        f'<g><animateTransform attributeName="transform" type="rotate" '
        f'values="-4 {x0 + 116} {y0 + 136};6 {x0 + 116} {y0 + 136};-4 {x0 + 116} {y0 + 136}" '
        f'dur="2.8s" repeatCount="indefinite"/>'
        f'<path d="M {x0 + 116} {y0 + 136} L {x0 + 140} {y0 + 143} L {x0 + 148} {y0 + 126} '
        f'L {x0 + 146} {y0 + 108} L {x0 + 138} {y0 + 101}" fill="none" stroke="{p["cat"]}" '
        f'stroke-width="7" stroke-linejoin="miter" stroke-linecap="butt"/></g>'
    )
    cat.append(tail)
    for index, cx in enumerate([x0 + 42, x0 + 105]):
        cy = y0 + 42
        cat.append(
            f'<g transform="translate({cx} {cy})"><g>'
            f'<animateTransform attributeName="transform" type="scale" '
            f'values="1 1;1 1;1 0.08;1 1;1 1" keyTimes="0;0.80;0.84;0.88;1" dur="5.2s" '
            f'begin="{index * 0.06}s" repeatCount="indefinite"/>'
            f'<rect x="-7" y="-7" width="14" height="14" fill="{p["eye"]}"/>'
            f'<rect x="-2" y="-5" width="4" height="10" fill="{p["pupil"]}">'
            f'<animate attributeName="x" values="-2;-2;2;2;-2;-2" keyTimes="0;0.22;0.34;0.56;0.68;1" '
            f'dur="6.4s" repeatCount="indefinite"/></rect>'
            f'<rect x="-6" y="-6" width="3" height="3" fill="#ffffff" opacity="0.75"/>'
            f'</g></g>'
        )
    cat.append(
        f'<path d="M {x0 + 69} {y0 + 64} L {x0 + 73.5} {y0 + 69} L {x0 + 78} {y0 + 64}" '
        f'fill="none" stroke="{p["cat_dark"]}" stroke-width="1.5"/>'
    )
    cat.append(
        f'<rect x="{x0 + 70}" y="{y0 + 57}" width="7" height="4" fill="{amber}"/>'
    )
    for sx, sy, ex, ey in [(x0 + 32, y0 + 56, x0 + 10, y0 + 50), (x0 + 32, y0 + 60, x0 + 8, y0 + 60),
                           (x0 + 32, y0 + 64, x0 + 10, y0 + 70), (x0 + 115, y0 + 56, x0 + 137, y0 + 50),
                           (x0 + 115, y0 + 60, x0 + 139, y0 + 60), (x0 + 115, y0 + 64, x0 + 137, y0 + 70)]:
        cat.append(
            f'<line x1="{sx}" y1="{sy}" x2="{ex}" y2="{ey}" stroke="{p["cat_dark"]}" '
            f'stroke-width="1" opacity="0.75"/>'
        )
    parts.append("<g>\n" + "\n".join(cat) + "\n</g>")

    parts.append(f'<rect x="14" y="180" width="48" height="4" fill="{p["border"]}"/>')
    parts.append(f'<rect x="14" y="200" width="48" height="4" fill="{p["border"]}"/>')
    parts.append(f'<rect x="33" y="168" width="7" height="56" fill="{p["cat_dark"]}"/>')
    parts.append(f'<circle cx="40" cy="196" r="3.5" fill="none" stroke="{amber}" stroke-width="2"/>')
    leash = "M 147 151 C 112 182 78 174 40 196"
    parts.append(f'<path d="{leash}" fill="none" stroke="{amber}" stroke-width="2.2" opacity="0.85"/>')
    parts.append(
        f'<circle r="2.4" fill="{emerald}"><animateMotion dur="3.2s" repeatCount="indefinite" '
        f'path="{leash}"/></circle>'
    )
    parts.append(
        f'<text x="147" y="248" text-anchor="middle" font-family="{FONT}" font-size="9.5" '
        f'letter-spacing="1.6" fill="{p["muted"]}">ON A SCOPE LEASH</text>'
    )

    parts.append(
        f'<text x="350" y="48" font-family="{FONT}" font-size="10" letter-spacing="2" '
        f'fill="{p["muted"]}">SCOPE-BOUND VERIFICATION HARNESS</text>'
    )
    parts.append(animated_word)
    parts.append(
        f'<g mask="url(#wm)"><rect x="330" y="{wy}" width="28" height="{word_h}" fill="#ffffff" opacity="0.5">'
        f'<animate attributeName="x" values="330;745" dur="3.8s" begin="1.4s" repeatCount="indefinite"/></rect></g>'
    )
    parts.append(
        f'<text x="350" y="180" font-family="{FONT}" font-size="10.5" letter-spacing="1.5" '
        f'fill="{p["muted"]}">CANDIDATES IN. PROOF OR REASON OUT.</text>'
    )

    nodes = [360, 520, 680, 850]
    labels = ["SCOPE", "HUNT", "REPLAY", "PROOF OR REASON"]
    parts.append(
        f'<line x1="360" y1="204" x2="850" y2="204" stroke="{p["border"]}" stroke-width="1" stroke-dasharray="3 4"/>'
    )
    pulses = [
        "0;0.02;0.18;0.28;1;emerald",
        "0;0.30;0.34;0.46;1;emerald",
        "0;0.54;0.58;0.70;1;emerald",
        "0;0.80;0.86;0.94;1;mixed",
    ]
    for cx, label, spec in zip(nodes, labels, pulses):
        t0, t1, t2, t3, _, mode = spec.split(";")
        if mode == "mixed":
            values = f"{p['track']};{emerald};{amber};{p['track']};{p['track']}"
        else:
            values = f"{p['track']};{emerald};{emerald};{p['track']};{p['track']}"
        parts.append(
            f'<circle cx="{cx}" cy="204" r="7" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>'
            f'<circle cx="{cx}" cy="204" r="3" fill="{p["track"]}">'
            f'<animate attributeName="fill" values="{values}" keyTimes="{t0};{t1};{t2};{t3};1" '
            f'dur="6s" repeatCount="indefinite"/></circle>'
            f'<text x="{cx}" y="228" text-anchor="middle" font-family="{FONT}" font-size="9" '
            f'letter-spacing="1" fill="{p["muted"]}">{label}</text>'
        )
    parts.append(
        f'<circle cx="360" cy="204" r="4" fill="{emerald}">'
        f'<animate attributeName="cx" values="360;360;520;520;680;680;850;850" '
        f'keyTimes="0;0.08;0.32;0.40;0.56;0.64;0.82;1" dur="6s" repeatCount="indefinite"/>'
        f'<animate attributeName="opacity" values="1;1;0;0;1" keyTimes="0;0.82;0.90;0.98;1" '
        f'dur="6s" repeatCount="indefinite"/></circle>'
    )

    badge = f"{stats['crates']} CRATES · ZERO UNSAFE · ONE BINARY · LIVE-VERIFIED RUNS"
    bx, by, bw, bh = 350, 252, 500, 30
    parts.append(
        f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" fill="{p["pill"]}" stroke="{p["border"]}" stroke-width="1"/>'
        f'<rect x="{bx}" y="{by}" width="4" height="{bh}" fill="{emerald}"/>'
        f'<rect x="{bx + bw - 4}" y="{by}" width="4" height="{bh}" fill="{amber}"/>'
        f'<text x="{bx + bw // 2}" y="{by + 19}" text-anchor="middle" font-family="{FONT}" '
        f'font-size="11.5" font-weight="700" letter-spacing="1" fill="{p["text"]}">{esc(badge)}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def flow_svg(theme):
    p = PALETTES[theme]
    W, H = 960, 276
    emerald, amber, crimson = p["emerald"], p["amber"], p["crimson"]
    cards = [
        (24, "SCOPE", "Rust policy checks run first.", "targets · windows · classes"),
        (260, "HUNT", "Planner, scanner, SARIF,", "or MCP sends candidates."),
        (496, "REPLAY", "Fresh container per candidate.", "Roles and negative controls."),
        (732, "PROOF OR REASON", "No proof, no confirmation.", "Receipt is tamper-evident."),
    ]
    windows = [(0.20, 0.36), (0.44, 0.60), (0.68, 0.84), (0.86, 0.99)]
    parts = [
        svg_open(W, H),
        f'<rect width="{W}" height="{H}" fill="{p["bg"]}"/>',
        f'<line x1="34" y1="30" x2="926" y2="30" stroke="{p["border"]}" stroke-width="1" stroke-dasharray="3 4"/>',
    ]
    parts.append(
        f'<rect x="24" y="25" width="12" height="10" fill="{emerald}">'
        f'<animate attributeName="x" values="24;119;355;591;827;827;950" '
        f'keyTimes="0;0.20;0.44;0.68;0.86;0.94;1" dur="8s" repeatCount="indefinite"/>'
        f'<animate attributeName="opacity" values="1;1;0;0;1" keyTimes="0;0.93;0.97;0.99;1" '
        f'dur="8s" repeatCount="indefinite"/></rect>'
    )
    for x, title, line1, line2 in cards:
        parts.append(
            f'<rect x="{x}" y="48" width="208" height="194" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>'
            f'<text x="{x + 16}" y="74" font-family="{FONT}" font-size="12" font-weight="700" '
            f'letter-spacing="1.4" fill="{p["text"]}">{title}</text>'
            f'<line x1="{x + 16}" y1="186" x2="{x + 192}" y2="186" stroke="{p["border"]}" stroke-width="1"/>'
            f'<text x="{x + 16}" y="204" font-family="{FONT}" font-size="9.5" fill="{p["text"]}">{line1}</text>'
            f'<text x="{x + 16}" y="218" font-family="{FONT}" font-size="9.5" fill="{p["muted"]}">{line2}</text>'
        )
    for (x, _, _, _), (t0, t1) in zip(cards, windows):
        parts.append(
            f'<rect x="{x}" y="48" width="208" height="194" fill="{emerald}" opacity="0">'
            f'<animate attributeName="opacity" values="0;0;0.09;0.04;0" keyTimes="0;{t0};{t0 + 0.03:.2f};{t1 - 0.03:.2f};{t1}" '
            f'dur="8s" repeatCount="indefinite"/></rect>'
            f'<rect x="{x}" y="48" width="208" height="194" fill="none" stroke="{emerald}" stroke-width="1.5" opacity="0">'
            f'<animate attributeName="opacity" values="0;0;0.9;0;0" keyTimes="0;{t0};{t0 + 0.02:.2f};{t1};1" '
            f'dur="8s" repeatCount="indefinite"/></rect>'
        )

    x = 24
    cx = x + 104
    for px in [cx - 46, cx - 3, cx + 40]:
        parts.append(f'<rect x="{px}" y="100" width="7" height="56" fill="{p["cat_dark"]}" opacity="0.75"/>')
    for py in [112, 132]:
        parts.append(f'<rect x="{cx - 58}" y="{py}" width="116" height="5" fill="{p["border"]}"/>')
    parts.append(f'<rect x="{cx - 23}" y="104" width="46" height="50" fill="{p["panel"]}"/>')
    parts.append(
        f'<path d="M {cx - 10} 126 L {cx - 10} 116 A 10 10 0 0 1 {cx + 10} 116 L {cx + 10} 126" '
        f'fill="none" stroke="{emerald}" stroke-width="2.5"/>'
        f'<rect x="{cx - 17}" y="126" width="34" height="26" fill="{p["panel_alt"]}" stroke="{emerald}" stroke-width="2"/>'
        f'<rect x="{cx - 2}" y="135" width="4" height="9" fill="{emerald}"/>'
    )

    x = 260
    cx = x + 104
    ys = [98, 124, 150]
    for i, y in enumerate(ys):
        parts.append(
            f'<rect x="{cx - 58}" y="{y}" width="116" height="22" fill="{p["panel_alt"]}" stroke="{p["border"]}" stroke-width="1"/>'
            f'<rect x="{cx - 46}" y="{y + 8}" width="6" height="6" fill="{[emerald, amber, p["slate"]][i]}"/>'
            f'<rect x="{cx - 32}" y="{y + 8}" width="{[62, 46, 54][i]}" height="6" fill="{p["border"]}"/>'
        )
    parts.append(
        f'<rect x="{cx - 58}" y="98" width="116" height="22" fill="none" stroke="{emerald}" stroke-width="1.5">'
        f'<animate attributeName="y" values="98;98;124;124;150;150;98;98" '
        f'keyTimes="0;0.20;0.26;0.44;0.50;0.68;0.74;1" dur="8s" repeatCount="indefinite"/></rect>'
    )

    x = 496
    cx = x + 104
    parts.append(
        f'<rect x="{cx - 62}" y="98" width="124" height="72" fill="{p["bg"]}" stroke="{p["border"]}" stroke-width="1"/>'
        f'<rect x="{cx - 62}" y="98" width="124" height="14" fill="{p["panel_alt"]}"/>'
        f'<rect x="{cx + 46}" y="102" width="5" height="5" fill="{crimson}"/>'
        f'<rect x="{cx + 36}" y="102" width="5" height="5" fill="{amber}"/>'
        f'<rect x="{cx + 26}" y="102" width="5" height="5" fill="{emerald}"/>'
    )
    for i, (ly, lw, fill, t0, t1) in enumerate(
        [(124, 94, emerald, 0.52, 0.66), (140, 70, p["muted"], 0.62, 0.74), (156, 84, amber, 0.72, 0.86)]
    ):
        parts.append(
            f'<rect x="{cx - 52}" y="{ly}" width="0" height="6" fill="{fill}">'
            f'<animate attributeName="width" values="0;0;{lw};{lw}" keyTimes="0;{t0};{t1};1" '
            f'dur="8s" repeatCount="indefinite"/></rect>'
        )

    x = 732
    cx = x + 104
    parts.append(
        f'<g opacity="0"><animate attributeName="opacity" values="0;0;0.35;1;1;0" '
        f'keyTimes="0;0.84;0.87;0.91;0.97;1" dur="8s" repeatCount="indefinite"/>'
        f'<rect x="{cx - 80}" y="94" width="160" height="40" fill="{p["panel_alt"]}" stroke="{emerald}" stroke-width="1"/>'
        f'<rect x="{cx - 80}" y="94" width="4" height="40" fill="{emerald}"/>'
        f'<path d="M {cx - 64} 114 L {cx - 58} 121 L {cx - 47} 106" fill="none" stroke="{emerald}" stroke-width="2.5"/>'
        f'<text x="{cx - 38}" y="112" font-family="{FONT}" font-size="11" font-weight="700" '
        f'letter-spacing="0.8" fill="{emerald}">CONFIRMED</text>'
        f'<text x="{cx - 38}" y="126" font-family="{FONT}" font-size="8.5" fill="{p["muted"]}">proof artifact sealed</text></g>'
    )
    parts.append(
        f'<g opacity="0"><animate attributeName="opacity" values="0;0;0.35;1;1;0" '
        f'keyTimes="0;0.90;0.92;0.95;0.985;1" dur="8s" repeatCount="indefinite"/>'
        f'<rect x="{cx - 80}" y="142" width="160" height="40" fill="{p["panel_alt"]}" stroke="{amber}" stroke-width="1"/>'
        f'<rect x="{cx - 80}" y="142" width="4" height="40" fill="{amber}"/>'
        f'<path d="M {cx - 64} 156 L {cx - 50} 170 M {cx - 50} 156 L {cx - 64} 170" '
        f'fill="none" stroke="{amber}" stroke-width="2.5"/>'
        f'<text x="{cx - 38}" y="160" font-family="{FONT}" font-size="11" font-weight="700" '
        f'letter-spacing="0.8" fill="{amber}">REJECTED</text>'
        f'<text x="{cx - 38}" y="174" font-family="{FONT}" font-size="8.5" fill="{p["muted"]}">reason in the ledger</text></g>'
    )
    parts.append(
        f'<text x="{W // 2}" y="264" text-anchor="middle" font-family="{FONT}" font-size="10" '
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
        f'<text x="26" y="27" font-family="{FONT}" font-size="12" font-weight="700" letter-spacing="1.4" fill="{palette["text"]}">FERAL // MEASURED VERIFICATION RUNS</text>',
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
    palette = PALETTES["dark"]
    width, height = 960, 12
    parts = [
        svg_open(width, height),
        f'<g opacity="0.55">'
        f'<rect x="24" y="5" width="56" height="2" fill="{palette["dim"]}"/>'
        f'<rect x="88" y="5" width="12" height="2" fill="{palette["emerald"]}"/>'
        f'<rect x="108" y="5" width="88" height="2" fill="{palette["dim"]}"/>'
        f'<rect x="204" y="5" width="16" height="2" fill="{palette["amber"]}"/>'
        f'<rect x="228" y="5" width="152" height="2" fill="{palette["dim"]}"/>'
        f'<rect x="388" y="4" width="4" height="4" fill="{palette["emerald"]}"/>'
        f'<rect x="400" y="5" width="160" height="2" fill="{palette["dim"]}"/>'
        f'<rect x="568" y="4" width="4" height="4" fill="{palette["crimson"]}"/>'
        f'<rect x="580" y="5" width="152" height="2" fill="{palette["dim"]}"/>'
        f'<rect x="740" y="5" width="16" height="2" fill="{palette["amber"]}"/>'
        f'<rect x="764" y="5" width="88" height="2" fill="{palette["dim"]}"/>'
        f'<rect x="860" y="5" width="12" height="2" fill="{palette["emerald"]}"/>'
        f'<rect x="880" y="5" width="56" height="2" fill="{palette["dim"]}"/>'
        "</g>",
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
