"""The client pipeline's nightly full scan: every catalogue job on the default branch, every finding counts.

    python ci/client_nightly.py --catalogue .change-intel/catalogue.toml --results DIR --needs-json "$NEEDS"
                                [--require-fingerprints] [--summary "$GITHUB_STEP_SUMMARY"]

Pull requests run the jobs decide chooses and count only the findings they introduce (findings = "new"). Once
choosing is switched on (accuracy-plan step 14.4) some jobs will not run on a pull request at all. This nightly run of
every job in the catalogue on the whole default branch is the safety net: whatever a pull request skipped, and every
old finding, is seen within a day. ci/github/client-nightly-example.yml is the workflow.

One row per catalogue job. Fail closed, as the gate: a job that did not succeed (format "exit"), left no readable
result, or whose result is not the file it wrote (its `result-sha256` output) fails; any finding fails, old or new,
so a red nightly means "someone look". Under the table, each SARIF job with findings lists them (rule, level,
file:line, message; at most 20 per job, all escaped), so nobody has to open the job's log to see what was found.
Exit 0 when every job passed, 1 otherwise.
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
from client_results import count_findings, sarif_finding_list  # noqa: E402
import plain_words as plain  # noqa: E402
from render_comment import code, esc  # noqa: E402

MAX_LISTED = 20  # findings listed per job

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


def finding_details(cat: ClientCatalogue, results_dir, rows: list[tuple]) -> dict[str, tuple[list, int]]:
    """For each SARIF job whose (trusted) result has findings: (findings listed, how many in all)."""
    out = {}
    for jid, _job, _kind, status, _shown, _ok in rows:
        job = cat.jobs[jid]
        if status == "findings" and job.format == "sarif":
            out[jid] = sarif_finding_list(result_path(results_dir, job), MAX_LISTED)
    return out


def render(cat: ClientCatalogue, rows: list[tuple], details: dict | None = None) -> str:
    bad = [r for r in rows if not r[5]]
    n = len(rows)
    what = f"{n} security job{'s' if n != 1 else ''} checked the whole main branch, old code included."
    if bad:
        head = f"⚠️ **{len(bad)} {'job needs' if len(bad) == 1 else 'jobs need'} a look.** {what}"
    elif cat.errors:
        head = f"❌ **The catalogue has errors, so this scan proves nothing.** {what}"
    else:
        head = f"✅ **Nothing found.** {what}"
    lines = ["## Nightly security scan", "", head, "",
             "| | Job | Kind | Result | Findings / detail |", "|---|---|---|---|---|"]
    for _jid, job, kind, status, shown, _ok in sorted(rows, key=lambda r: (r[5], r[0])):
        lines.append(f"| {ICON.get(status, '❌')} | `{job}` | {kind} | {plain.STATUS.get(status, status)} | {shown.replace('|', '/')} |")
    for jid, (found, total) in sorted((details or {}).items()):
        if not found:
            continue
        lines += ["", f"**{code(cat.jobs[jid].job)}**: {total} finding{'s' if total != 1 else ''}", ""]
        for rule, level, where, text in found:
            parts = [code(rule) if rule else "(no rule)"]
            if level:
                parts.append(esc(level, 20))
            parts.append(esc(where, 200) if where else "(no location)")
            if text:
                parts.append(esc(text, 200))
            lines.append("- " + " · ".join(parts))
        if total > len(found):
            lines.append(f"- … and {total - len(found)} more: the job's result file has them all")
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
    text = render(cat, rows, finding_details(cat, args.results, rows))
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if cat.errors or any(not r[5] for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
