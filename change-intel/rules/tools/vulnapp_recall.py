#!/usr/bin/env python3
"""Recall check on intentionally vulnerable apps (every file treated as newly added).

    git clone --depth 1 https://github.com/juice-shop/juice-shop /tmp/repos/juice-shop
    git clone --depth 1 https://github.com/digininja/DVWA /tmp/repos/DVWA
    python rules/tools/vulnapp_recall.py --juice-shop /tmp/repos/juice-shop --dvwa /tmp/repos/DVWA

Juice Shop marks vulnerable lines with `vuln-code-snippet vuln-line <challenge>`: a challenge
counts as found when a content rule fires on (or next to) one of its marked lines.
DVWA ships each vulnerability as low.php (vulnerable) and impossible.php (hardened): the
floor of each is printed side by side (want: low.php raised, impossible.php quiet).
"""

import argparse
import collections
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check  # noqa: E402


def as_added(path: Path, rel: str) -> check.FileDiff:
    f = check.FileDiff(None, rel)
    text = path.read_text(encoding="utf-8", errors="replace")
    f.lines = [check.Line("+", ln, None, i) for i, ln in enumerate(text.splitlines(), 1)]
    return f


def juice_shop(root: Path, rules) -> None:
    marked = collections.defaultdict(list)
    signals = collections.defaultdict(list)
    for p in root.rglob("*"):
        if not p.is_file() or "node_modules" in p.parts or p.suffix not in (".ts", ".js", ".yml", ".html", ".json"):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if "vuln-code-snippet vuln-line" not in text:
            continue
        rel = p.relative_to(root).as_posix()
        signals[rel] = check.scan_content_rules([as_added(p, rel)], rules)
        for i, ln in enumerate(text.splitlines(), 1):
            if m := re.search(r"vuln-code-snippet vuln-line ([\w ]+)", ln):
                for challenge in m.group(1).split():
                    marked[challenge].append((rel, i))
    found = 0
    for challenge, locs in sorted(marked.items()):
        ids = sorted({s["id"] for rel, i in locs for s in signals[rel] if abs(s["line"] - i) <= 1})
        found += bool(ids)
        print(f"{'HIT ' if ids else 'miss'} {challenge:38} {locs[0][0]}:{locs[0][1]}  {ids[:3]}")
    print(f"Juice Shop: {found}/{len(marked)} challenges found\n")


def dvwa(root: Path, rules) -> None:
    for d in sorted(p for p in (root / "vulnerabilities").iterdir() if p.is_dir()):
        cols = []
        for level in ("low", "impossible"):
            p = d / "source" / f"{level}.php"
            if p.exists():
                sig = check.scan_content_rules([as_added(p, f"vulnerabilities/{d.name}/source/{level}.php")], rules)
                cols.append(f"{level}: {check.deterministic_floor(sig):8} {sorted({s['id'] for s in sig})[:3]}")
        if cols:
            print(f"{d.name:14} " + " | ".join(cols))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--juice-shop", type=Path)
    ap.add_argument("--dvwa", type=Path)
    args = ap.parse_args()
    rules = check.load_rules()
    if args.juice_shop:
        juice_shop(args.juice_shop, rules)
    if args.dvwa:
        dvwa(args.dvwa, rules)
    return 0


if __name__ == "__main__":
    sys.exit(main())
