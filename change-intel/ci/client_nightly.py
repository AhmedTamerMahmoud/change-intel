"""The client pipeline's nightly full scan: every catalogue job on the default branch, every finding counts.

    python ci/client_nightly.py --catalogue .change-intel/catalogue.toml --results DIR --needs-json "$NEEDS"
                                [--require-fingerprints] [--summary "$GITHUB_STEP_SUMMARY"]

Pull requests run the jobs decide chooses and count only the findings they introduce (findings = "new"). Once
choosing is switched on (accuracy-plan step 14.4) some jobs will not run on a pull request at all. This nightly run of
every job in the catalogue on the whole default branch is the safety net: whatever a pull request skipped, and every
old finding, is seen within a day. ci/github/client-nightly-example.yml is the workflow.

One row per catalogue job. Fail closed, as the gate: a job that did not succeed (format "exit"), left no readable
result, or whose result is not the file it wrote (its `result-sha256` output) fails; any finding fails, old or new,
so a red nightly means "someone look". Exit 0 when every job passed, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load, result_path  # noqa: E402
from client_gate import result_untrusted  # noqa: E402
from client_results import count_findings  # noqa: E402

ICON = {"passed": "✅", "findings": "⚠️", "error": "❌", "no result": "❌", "untrusted result": "❌"}


def evaluate(cat: ClientCatalogue, results_dir, needs: dict, require: bool = False) -> list[tuple]:
    """Rows: (catalogue id, job, kind, status, findings shown, ok)."""
    rows = []
    for jid, job in cat.jobs.items():
        kind = "baseline" if jid in cat.baseline else "optional"
        j = needs.get(job.job)
        state = str(j.get("result", "missing")) if isinstance(j, dict) else "missing"
        shown = "—"
        if state not in ("success", "failure"):
            status = state
        elif job.format == "exit":
            status = "passed" if state == "success" else "error"
        elif why := result_untrusted(job, needs, result_path(results_dir, job), require):
            status, shown = "untrusted result", why[:120]
        else:
            n, problem = count_findings(result_path(results_dir, job), job.format)
            if problem:
                status, shown = "no result", problem[:120]
            elif n:
                status, shown = "findings", str(n)
            elif state == "failure":
                status, shown = "error", "the job failed and its report shows no findings"
            else:
                status, shown = "passed", "0"
        rows.append((jid, job.job, kind, status, shown, status == "passed"))
    return rows


def render(cat: ClientCatalogue, rows: list[tuple]) -> str:
    bad = [r for r in rows if not r[5]]
    lines = ["## change-intel nightly full scan (client jobs)", "",
             f"{len(rows)} jobs on the whole default branch, every finding counts: "
             + (f"**{len(bad)} need a look**" if bad else "nothing found"), "",
             "| | Job | Kind | Status | Findings / detail |", "|---|---|---|---|---|"]
    for _jid, job, kind, status, shown, _ok in sorted(rows, key=lambda r: (r[5], r[0])):
        lines.append(f"| {ICON.get(status, '❌')} | `{job}` | {kind} | {status} | {shown.replace('|', '/')} |")
    if cat.errors:
        lines += ["", *[f"- ❌ catalogue: {e}" for e in cat.errors]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Nightly full scan summary for a client pipeline")
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--needs-json", default="{}")
    ap.add_argument("--require-fingerprints", action="store_true")
    ap.add_argument("--summary")
    args = ap.parse_args(argv)
    cat = load(args.catalogue)
    try:
        needs = json.loads(args.needs_json or "{}")
    except json.JSONDecodeError:
        needs = {}
    rows = evaluate(cat, args.results, needs if isinstance(needs, dict) else {}, args.require_fingerprints)
    text = render(cat, rows)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if cat.errors or any(not r[5] for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
