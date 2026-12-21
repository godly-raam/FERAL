#!/usr/bin/env python3
import json
import re
import subprocess
from pathlib import Path

from feral_scenes import (
    flow_frames,
    hero_frames,
    metrics_image,
    save_gif,
    showcase_frames,
)

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
REPORTS = ROOT / "benchmarks" / "reports"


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
    planner_line = next((line for line in text.splitlines() if line.startswith("- Planner:")), "")
    mock = "mock" in planner_line.lower()
    replay = "replay" in provider.lower()
    mode = "REPLAY" if replay else ("MOCK" if mock else "LIVE")
    date = generated_date(text)
    if kind == "juice":
        sub = f"{model} · Ollama · {date}"
    elif kind == "crapi":
        sub = f"llm + replay · MatrixSweep · {date}"
    else:
        sub = f"mock planner · {likely} likely · {date}"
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
        subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT)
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


def divider_svg():
    width, height = 960, 22
    line = "#b08e9a"
    gold = "#e0a13c"
    emerald = "#3da36c"
    pink = "#de7f93"
    teal = "#4f9e99"
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect x="24" y="10" width="396" height="2" fill="{line}" opacity="0.65"/>',
        f'<rect x="540" y="10" width="396" height="2" fill="{line}" opacity="0.65"/>',
        f'<rect x="24" y="10" width="42" height="2" fill="{gold}"/>',
        f'<rect x="894" y="10" width="42" height="2" fill="{emerald}"/>',
    ]
    for x in (118, 238, 358, 602, 722, 842):
        parts.append(f'<rect x="{x}" y="9" width="4" height="4" fill="{line}" opacity="0.8"/>')
    for x, col in ((178, pink), (298, teal), (662, teal), (782, pink)):
        parts.append(f'<rect x="{x}" y="8" width="6" height="6" fill="{col}" transform="rotate(45 {x + 3} 11)"/>')
    for x, col in ((76, teal), (884, pink)):
        parts.append(f'<rect x="{x - 5}" y="14" width="12" height="8" fill="{col}"/>')
        for dx, dy in ((-8, -4), (0, -7), (8, -4)):
            parts.append(f'<rect x="{x + dx - 2}" y="{11 + dy}" width="5" height="5" fill="{col}"/>')
    parts.extend(
        [
            f'<rect x="466" y="9" width="28" height="4" fill="{line}" opacity="0.5"/>',
            f'<polygon points="480,1 486,10 480,20 474,10" fill="{gold}"/>',
            f'<polygon points="480,4 484,10 480,16 476,10" fill="#2b1f3a"/>',
            f'<rect x="479" y="8" width="2" height="4" fill="#fff1dc"/>',
            f'<rect x="452" y="7" width="6" height="8" fill="{emerald}"/>',
            f'<rect x="502" y="7" width="6" height="8" fill="{pink}"/>',
            f'<rect x="436" y="10" width="8" height="2" fill="{teal}"/>',
            f'<rect x="516" y="10" width="8" height="2" fill="{teal}"/>',
            "</svg>",
        ]
    )
    return "\n".join(parts)


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    stats = workspace_stats()
    rows = [
        load_report("juice-shop-live.md", "JUICE SHOP · LIVE", "juice"),
        load_report("crapi-live.md", "OWASP CRAPI · REPLAY", "crapi"),
        load_report("dvga-live.md", "DVGA · MOCK", "dvga"),
    ]
    save_gif(ASSETS / "feral-hero-dark.gif", hero_frames("dark", stats), 110)
    save_gif(ASSETS / "feral-hero-light.gif", hero_frames("light", stats), 110)
    save_gif(ASSETS / "feral-mascot.gif", showcase_frames(), 120)
    save_gif(ASSETS / "feral-flow-dark.gif", flow_frames("dark"), 120)
    save_gif(ASSETS / "feral-flow-light.gif", flow_frames("light"), 120)
    metrics_image("dark", rows, stats).save(ASSETS / "feral-metrics-dark.png", optimize=True)
    metrics_image("light", rows, stats).save(ASSETS / "feral-metrics-light.png", optimize=True)
    (ASSETS / "feral-divider.svg").write_text(divider_svg() + "\n", encoding="utf-8")
    for name in [
        "feral-hero-dark.gif",
        "feral-hero-light.gif",
        "feral-mascot.gif",
        "feral-flow-dark.gif",
        "feral-flow-light.gif",
        "feral-metrics-dark.png",
        "feral-metrics-light.png",
        "feral-divider.svg",
    ]:
        print(f"wrote assets/{name}")


if __name__ == "__main__":
    main()
