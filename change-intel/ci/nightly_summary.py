"""Summary of a nightly full scan: one line per catalogue test from its result.json.

    python ci/nightly_summary.py --results results/ [--summary "$GITHUB_STEP_SUMMARY"]

Covers every catalogue test except `nightly = false` ones (the same list as `matrix.py --all`).
Exit 1 when a test found something, errored or left no result (fail closed: a missing result is not a pass), so the
nightly run is red until someone looks. `skipped` (a test that needs a running app, none configured) and
`not_applicable` (nothing to scan) are listed but do not fail the run. Results are read only from
`<results>/change-intel-nightly-<id>/<id>/result.json` with a matching id (the same rule as ci/guard_check.py).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import load_catalogue, safe_console  # noqa: E402

ICON = {"passed": "✅", "findings": "⚠️", "not_applicable": "➖", "skipped": "⏭️", "error": "❌", "missing": "❌"}


def read(results: Path, ids: list[str]) -> dict[str, dict]:
    out = {}
    for tid in ids:
        f = results / f"change-intel-nightly-{tid}" / tid / "result.json"
        try:
            r = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out[tid] = {"status": "missing", "detail": "no result (the job did not run or did not upload)"}
            continue
        if r.get("id") != tid:
            out[tid] = {"status": "error", "detail": f"result.json names another test ({r.get('id')!r})"}
            continue
        out[tid] = {"status": str(r.get("status", "error")), "detail": str(r.get("detail", ""))[:200]}
    return out


def render(res: dict[str, dict]) -> str:
    bad = [t for t, r in res.items() if r["status"] in ("findings", "error", "missing")]
    lines = ["## change-intel nightly full scan", "",
             f"{len(res)} tests on the whole repository: " + (f"**{len(bad)} need a look**" if bad else "nothing found"),
             "", "| | test | status | detail |", "|---|---|---|---|"]
    for t, r in sorted(res.items(), key=lambda kv: (kv[1]["status"] not in ("findings", "error", "missing"), kv[0])):
        detail = r["detail"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {ICON.get(r['status'], '❌')} | `{t}` | {r['status']} | {detail} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", required=True)
    ap.add_argument("--catalogue")
    ap.add_argument("--summary")
    a = ap.parse_args(argv)
    cat = load_catalogue(a.catalogue)
    res = read(Path(a.results), [t for t, spec in cat.tests.items() if spec.nightly])
    md = render(res)
    print(md)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write(md)
    return 1 if any(r["status"] in ("findings", "error", "missing") for r in res.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
