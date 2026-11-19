"""The final merge gate: one required status check for branch protection.

    python ci/gate.py --assessment assessment.json --results DIR [--needs-json "$NEEDS"]
                      [--fail-on-findings | --no-fail-on-findings] [--allow-skipped]

Passes only when:
  1. the guard holds (ci/guard_check.py: baseline intact in catalogue, assessment and results);
  2. every test CI selected (baseline ∪ policy matches ∪ valid engine picks) left a result that is
     passed or not_applicable (findings fail unless --no-fail-on-findings; skipped fails unless
     --allow-skipped; error or missing always fails);
  3. if human review is required (assessment says so, effective risk >= high, or the assessment is
     missing/invalid) the human-review job finished with `success` (= a reviewer approved);
  4. the jobs in --needs-json (the workflow's `toJSON(needs)`) that must succeed did succeed.

Everything is re-derived from the catalogue and the assessment here; job outputs are only used
for job results. Writes a table to $GITHUB_STEP_SUMMARY when set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import load_assessment, load_catalogue, risk_rank, select_tests, safe_console  # noqa: E402
from guard_check import check_assessment, check_catalogue, check_results, read_results  # noqa: E402

MUST_SUCCEED = ("assess",)


def evaluate(cat, assessment, problems_in, results: dict[str, dict], needs: dict, *,
             fail_on_findings: bool = True, allow_skipped: bool = False) -> tuple[list[str], list[tuple]]:
    problems: list[str] = list(problems_in)
    rows: list[tuple] = []
    sel = select_tests(cat, assessment)

    for tid in sel.all:
        r = results.get(tid)
        status = r.get("status") if r else "missing"
        ok = status in ("passed", "not_applicable") or (status == "findings" and not fail_on_findings) \
            or (status == "skipped" and allow_skipped)
        rows.append((tid, "baseline" if tid in sel.baseline else "added", status,
                     (r or {}).get("findings"), ok))
        if not ok:
            detail = (r or {}).get("detail", "no result.json was uploaded")
            problems.append(f"test {tid}: {status} ({str(detail)[:200]})")

    review_needed = (assessment is None or bool(problems_in) or bool(assessment.get("human_review"))
                     or risk_rank(sel.risk) >= risk_rank("high"))
    review_result = (needs.get("human-review") or {}).get("result", "missing")
    if review_needed and review_result != "success":
        problems.append(f"human review required but the human-review job is {review_result!r}")

    for job in MUST_SUCCEED:
        if job in needs and needs[job].get("result") != "success":
            problems.append(f"job {job} finished with {needs[job].get('result')!r}")
    return problems, rows


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Final change-intel merge gate")
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--catalogue")
    ap.add_argument("--needs-json", default="{}")
    ap.add_argument("--fail-on-findings", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--allow-skipped", action="store_true")
    args = ap.parse_args(argv)

    cat = load_catalogue(args.catalogue)
    assessment, a_problems = load_assessment(args.assessment)
    try:
        needs = json.loads(args.needs_json or "{}")
    except json.JSONDecodeError:
        needs = {}
    if not isinstance(needs, dict):
        needs = {}

    problems = check_catalogue(cat)
    if assessment is not None:
        problems += check_assessment(cat, assessment)
    problems += check_results(cat, Path(args.results))
    results = read_results(Path(args.results))
    more, rows = evaluate(cat, assessment, [f"assessment: {p}" for p in a_problems], results, needs,
                          fail_on_findings=args.fail_on_findings, allow_skipped=args.allow_skipped)
    problems += [p for p in more if p not in problems]

    lines = ["## Change-intel gate", "", "| Test | Kind | Status | Findings | OK |", "|---|---|---|---|---|"]
    for tid, kind, status, findings, ok in rows:
        lines.append(f"| `{tid}` | {kind} | {status} | {'—' if findings is None else findings} | "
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
