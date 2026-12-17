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
        f'<svg xmlns="&#104;ttp://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">'
    )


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
    palette = PALETTES[theme]
    width, height = 960, 280
    word = "FERAL"
    pitch, block = 14, 12
    total_cols = len(word) * 5 + (len(word) - 1)
    word_width = total_cols * pitch - (pitch - block)
    word_height = 7 * pitch - (pitch - block)
    x0 = (width - word_width) // 2
    y0 = 76
    word_svg, _, _ = pixel_word(
        word,
        x0,
        y0,
        pitch,
        block,
        palette["ice"] if theme == "dark" else palette["text"],
        [palette["emerald"], palette["amber"], palette["crimson"], palette["emerald"]],
    )
    pulses = []
    pulse_specs = [
        (x0 + 2, 58, 24, palette["emerald"]),
        (x0 + 52, 58, 14, palette["amber"]),
        (x0 + 108, 58, 28, palette["emerald"]),
        (x0 + 184, 58, 14, palette["crimson"]),
        (x0 + 236, 58, 22, palette["amber"]),
        (x0 + 306, 58, 26, palette["emerald"]),
        (x0 + 364, 58, 16, palette["amber"]),
    ]
    for x, y, w, color in pulse_specs:
        pulses.append(f'<rect x="{x}" y="{y}" width="{w}" height="4" fill="{color}"/>')
    for index, (dx, color) in enumerate(
        [(6, palette["emerald"]), (48, palette["amber"]), (158, palette["emerald"]), (342, palette["crimson"])]
    ):
        size = 4 if index % 2 == 0 else 3
        pulses.append(
            f'<rect x="{x0 + dx}" y="{y0 - 8 - size}" width="{size}" height="{size}" fill="{color}" opacity="0.9"/>'
        )
    badge = f"{stats['crates']}/{stats['crates']} CRATES · ZERO UNSAFE · SINGLE BINARY"
    badge_w = max(430, len(badge) * 8 + 48)
    badge_x = (width - badge_w) // 2
    badge_y = 206
    badge_h = 34
    pill = [
        f'<rect x="{badge_x}" y="{badge_y}" width="{badge_w}" height="{badge_h}" fill="{palette["pill"]}" stroke="{palette["border"]}" stroke-width="1"/>',
        f'<rect x="{badge_x}" y="{badge_y}" width="4" height="{badge_h}" fill="{palette["emerald"]}"/>',
        f'<rect x="{badge_x + badge_w - 4}" y="{badge_y}" width="4" height="{badge_h}" fill="{palette["amber"]}"/>',
        f'<rect x="{badge_x + 16}" y="{badge_y + 14}" width="6" height="6" fill="{palette["emerald"]}"/>',
        f'<rect x="{badge_x + badge_w - 22}" y="{badge_y + 14}" width="6" height="6" fill="{palette["crimson"]}"/>',
        f'<text x="{width // 2}" y="{badge_y + 22}" text-anchor="middle" font-family="{FONT}" font-size="13" font-weight="700" letter-spacing="1.1" fill="{palette["text"]}">{esc(badge)}</text>',
    ]
    return "\n".join(
        [
            svg_open(width, height),
            gradient_defs(palette),
            backdrop(width, height, 31017, palette),
            "\n".join(pulses),
            word_svg,
            "\n".join(pill),
            "</svg>",
        ]
    )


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
        "feral-metrics-dark.svg": metrics_svg("dark", rows, stats),
        "feral-metrics-light.svg": metrics_svg("light", rows, stats),
        "feral-divider.svg": divider_svg(),
    }
    for name, content in outputs.items():
        (ASSETS / name).write_text(content + "\n", encoding="utf-8")
        print(f"wrote assets/{name}")


if __name__ == "__main__":
    main()
