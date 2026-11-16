"""Print the test catalogue as a Markdown table (used in policy/README.md; a test keeps it in sync).

    python ci/catalogue_doc.py            # print the table
    python ci/catalogue_doc.py --write    # replace the table between the markers in policy/README.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import CATEGORIES, PROJECT_DIR, load_catalogue  # noqa: E402

README = PROJECT_DIR / "policy" / "README.md"
START, END = "<!-- catalogue-table:start -->", "<!-- catalogue-table:end -->"


def table() -> str:
    cat = load_catalogue()
    rows = ["| Test | Tool | Triggered by | Min risk | Needs | Typical runtime |", "|---|---|---|---|---|---|"]
    for t in cat.tests.values():
        trig = "**baseline: always**" if t.id in cat.baseline else ", ".join(t.categories)
        if t.raw.get("triggers"):
            facts = ", ".join(f"`{f}`" for f in t.raw["triggers"])
            trig = f"{trig}; facts: {facts}" if trig else f"facts only: {facts}"
        needs = []
        if t.needs_app:
            needs.append("running app")
        if t.needs_history:
            needs.append("git history")
        rows.append(f"| `{t.id}` | {t.tool} | {trig} | {'—' if t.id in cat.baseline else t.min_risk} | "
                    f"{', '.join(needs) or '—'} | {t.raw.get('expected_runtime', '')} |")
    rows += ["", "Coverage by category (added tests, lowest trigger first):", "",
             "| Category | Tests |", "|---|---|"]
    order = ["none", "low", "medium", "high", "critical"]
    for c in CATEGORIES:
        hits = sorted((t for t in cat.tests.values() if c in t.categories), key=lambda t: order.index(t.min_risk))
        rows.append(f"| `{c}` | " + ", ".join(f"`{t.id}` ({t.min_risk}+)" for t in hits) + " |")
    return "\n".join(rows)


def render_readme(text: str) -> str:
    a, b = text.index(START) + len(START), text.index(END)
    return text[:a] + "\n" + table() + "\n" + text[b:]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    if args.write:
        README.write_text(render_readme(README.read_text(encoding="utf-8")), encoding="utf-8")
    else:
        print(table())
    return 0


if __name__ == "__main__":
    sys.exit(main())
