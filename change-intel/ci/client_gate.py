"""The gate for a client pipeline: the one required check when the agent decides on the client's own jobs.

    python ci/client_gate.py --catalogue CLIENT_CATALOGUE --assessment assessment.json --results DIR
                             --needs-json "$NEEDS" [--decide-job decide] [--review-job human-review]

Re-derives the decision (ci/decide.py) from the catalogue and the assessment, never from job outputs, then checks
every chosen job (docs/decision-maker-integration.md section 6):

    chosen job skipped, cancelled, missing from `needs`      fail
    chosen job with a results file: file missing / unreadable fail ("no result" never means "nothing found")
                                    findings                 fail when fail_on_findings
                                    0 findings, job failed   fail (the tool broke)
    chosen job with format "exit":  anything but success     fail
    decide not success                                       fail
    review required, review job not success                  fail

Results are read only from DIR/change-intel-result-<id>/<results> (one artifact per job, named by id), so one job's
upload cannot stand in for another's. Writes a table to $GITHUB_STEP_SUMMARY when set. Exit 0 pass, 1 fail.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import load_assessment, safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load, result_path  # noqa: E402
from client_results import count_findings  # noqa: E402
from decide import decide  # noqa: E402


def evaluate(cat: ClientCatalogue, assessment, a_problems, results_dir, needs: dict, *,
             decide_job: str = "decide", review_job: str = "human-review") -> tuple[list[str], list[tuple]]:
    d = decide(cat, assessment, a_problems)
    problems = list(d.problems)
    rows: list[tuple] = []
    for jid in d.run:
        job = cat.jobs[jid]
        state = (needs.get(job.job) or {}).get("result", "missing") if isinstance(needs.get(job.job), dict) \
            else "missing"
        kind = "baseline" if jid in d.baseline else "optional"
        findings = None
        if state not in ("success", "failure"):
            status, ok, why = state, False, f"job {job.job} is {state!r}"
        elif job.format == "exit":
            status, ok, why = ("passed", True, "") if state == "success" else ("failed", False,
                                                                              f"job {job.job} failed")
        else:
            findings, problem = count_findings(result_path(results_dir, job), job.format)
            if problem:
                status, ok, why = "no result", False, f"job {job.job}: {problem}"
            elif findings:
                status = "findings"
                ok = not cat.fail_on_findings
                why = f"job {job.job}: {findings} finding(s)"
            elif state == "failure":
                status, ok, why = "error", False, f"job {job.job} failed and its report shows no findings"
            else:
                status, ok, why = "passed", True, ""
        rows.append((jid, job.job, kind, status, findings, ok))
        if not ok:
            problems.append(why)

    ds = (needs.get(decide_job) or {}).get("result", "missing") if isinstance(needs.get(decide_job), dict) \
        else "missing"
    if ds != "success":
        problems.append(f"job {decide_job} is {ds!r}")
    if d.review_required:
        rs = (needs.get(review_job) or {}).get("result", "missing") if isinstance(needs.get(review_job), dict) \
            else "missing"
        if rs != "success":
            problems.append(f"human review required ({'; '.join(d.review_reasons[:3])}) but job {review_job} "
                            f"is {rs!r}")
    return problems, rows


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Change-intel gate for a client pipeline")
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--needs-json", default="{}")
    ap.add_argument("--decide-job", default="decide")
    ap.add_argument("--review-job", default="human-review")
    args = ap.parse_args(argv)

    cat = load(args.catalogue)
    assessment, a_problems = load_assessment(args.assessment)
    try:
        needs = json.loads(args.needs_json or "{}")
    except json.JSONDecodeError:
        needs = {}
    if not isinstance(needs, dict):
        needs = {}
    problems, rows = evaluate(cat, assessment, a_problems, args.results, needs,
                              decide_job=args.decide_job, review_job=args.review_job)

    lines = ["## Change-intel gate", "", "| Job | Kind | Status | Findings | OK |", "|---|---|---|---|---|"]
    for _jid, job, kind, status, findings, ok in rows:
        lines.append(f"| `{job}` | {kind} | {status} | {'—' if findings is None else findings} | "
                     f"{'✅' if ok else '❌'} |")
    lines.append("")
    lines += [f"- ❌ {p}" for p in problems] or ["- ✅ all required checks passed"]
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
