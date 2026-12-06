#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="check"
if [[ "${1:-}" == "--update" ]]; then
  MODE="update"
elif [[ $# -gt 0 ]]; then
  echo "usage: $0 [--update]" >&2
  exit 2
fi

ROOT="$ROOT" MODE="$MODE" python3 - <<'PY'
import json
import os
import re
import sys

ROOT = os.environ["ROOT"]
MODE = os.environ["MODE"]
BASELINE = os.path.join(ROOT, ".comment-ratchet.json")
COMMENT = re.compile(r"^[ \t]*//")
SAFETY = re.compile(r"^[ \t]*//[ \t]*SAFETY:")


def count(path):
    total = 0
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if COMMENT.match(line) and not SAFETY.match(line):
                total += 1
    return total


counts = {}
crates = os.path.join(ROOT, "crates")
for dirpath, dirnames, filenames in os.walk(crates):
    dirnames[:] = sorted(d for d in dirnames if d not in ("target", ".git"))
    for name in sorted(filenames):
        if not name.endswith(".rs"):
            continue
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, ROOT).replace(os.sep, "/")
        n = count(full)
        if n:
            counts[rel] = n

total_now = sum(counts.values())

if MODE == "update":
    payload = {
        "version": 1,
        "rule": "comment lines per .rs file (// SAFETY: excluded); may only decrease",
        "generated_by": "scripts/comment-ratchet.sh --update",
        "files": dict(sorted(counts.items())),
    }
    with open(BASELINE, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    print(f"comment-ratchet: baseline updated -> {total_now} comment lines in {len(counts)} files")
    sys.exit(0)

try:
    with open(BASELINE, encoding="utf-8") as handle:
        baseline = json.load(handle).get("files", {})
except FileNotFoundError:
    print("comment-ratchet: .comment-ratchet.json is missing; run scripts/comment-ratchet.sh --update")
    sys.exit(1)

violations = []
for rel, n in sorted(counts.items()):
    allowed = baseline.get(rel, 0)
    if n > allowed:
        violations.append((rel, n, allowed))

if violations:
    print("comment-ratchet: comment lines increased above the committed baseline\n")
    for rel, n, allowed in violations:
        where = "new file" if rel not in baseline else "baseline"
        print(f"  {rel}: {n} comment lines (allowed {allowed}, {where})")
    print(
        "\nRefactor the explanation into docs/adr/ (decision records) or "
        "docs/TECH_DEBT.md (excuses), delete the comment, then lower the "
        "baseline with: scripts/comment-ratchet.sh --update"
    )
    sys.exit(1)

stale = sorted(set(baseline) - set(counts))
if stale:
    print(f"comment-ratchet: {len(stale)} baseline entries are now clean; run --update to prune")

print(
    f"comment-ratchet: ok — {total_now} comment lines in {len(counts)} files "
    f"(baseline {sum(baseline.values())})"
)
PY
