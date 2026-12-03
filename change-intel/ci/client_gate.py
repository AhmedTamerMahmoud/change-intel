"""The gate for a client pipeline: the one required check when the agent decides on the client's own jobs.

    python ci/client_gate.py --catalogue CLIENT_CATALOGUE --assessment assessment.json --results DIR
                             --needs-json "$NEEDS" [--diff changes.diff] [--require-fingerprints]
                             [--decide-job decide] [--review-job human-review]

Re-derives the decision (ci/decide.py) from the catalogue and the assessment, never from job outputs, then checks
every chosen job (docs/decision-maker-integration.md section 6):

    chosen job skipped, cancelled, missing from `needs`      fail
    chosen job with a results file: file missing / unreadable fail ("no result" never means "nothing found")
                                    findings                 fail when fail_on_findings (with findings = "new":
                                                             only findings the PR introduced, read from --diff,
                                                             the diff of the tree the jobs scanned)
                                    0 findings, job failed   fail (the tool broke)
    chosen job with format "exit":  anything but success     fail
    decide not success                                       fail
    review required, review job not success                  fail

Results are read only from DIR/change-intel-result-<id>/<results> (one artifact per job, named by id), so one job's
upload cannot stand in for another's. Without a readable --diff every finding counts (noted in the summary).

Fingerprints. Any job of the run that runs the pull request's code (the client's tests, a build) can get the run's
artifact token from the runner and delete and re-upload another job's artifact: a forged assessment (risk none, no
review), an empty diff (every finding old), a clean SARIF. It cannot change another job's outputs. So `decide` outputs
the SHA-256 of the files it hands over (`handover`: "assessment.json=<sha256> changes.diff=<sha256>") and every job
with a result file outputs that file's SHA-256 (`result-sha256`); the gate reads them from `needs` and trusts a file
only when it matches:

    decide's assessment.json not listed or different          the assessment is unusable (fail, review required)
    decide's changes.diff different                          fail; a diff decide did not list is ignored
    a result file different from its job's result-sha256      fail
    a result file with no result-sha256 (--require-fingerprints)  fail

Without --require-fingerprints, files with no fingerprint are trusted as before (older workflows) and the summary
says so. Writes a table to $GITHUB_STEP_SUMMARY when set. Exit 0 pass, 1 fail.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import load_assessment, safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load, result_path  # noqa: E402
from client_results import count_findings, load_changed_lines  # noqa: E402
from decide import decide  # noqa: E402

HANDOVER_OUTPUT = "handover"        # decide's output: "<file>=<sha256> ..." for the files it hands to the gate
RESULT_OUTPUT = "result-sha256"     # a result job's output: the SHA-256 of the result file it uploaded
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def job_outputs(needs: dict, job: str) -> dict:
    j = needs.get(job)
    out = j.get("outputs") if isinstance(j, dict) else None
    return out if isinstance(out, dict) else {}


def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def parse_handover(text) -> dict[str, str]:
    """decide's `handover` output -> {file name: sha256}. Anything malformed is left out (so it is not trusted)."""
    out: dict[str, str] = {}
    for tok in str(text or "").split():
        name, _, digest = tok.partition("=")
        if name and _SHA256.match(digest.lower()):
            out[name] = digest.lower()
    return out


def result_untrusted(job, needs: dict, path: Path, require: bool) -> str | None:
    """Why a job's result file cannot be trusted, or None. A missing file is left to count_findings."""
    if not path.is_file():
        return None
    want = str(job_outputs(needs, job.job).get(RESULT_OUTPUT) or "").strip().lower()
    if not want:
        if not require:
            return None
        return (f"{job.results} has no fingerprint (the job's `outputs.{RESULT_OUTPUT}` is empty): another job of "
                "the run may have uploaded it")
    if not _SHA256.match(want):
        return f"`outputs.{RESULT_OUTPUT}` is not a SHA-256"
    if sha256_file(path) != want:
        return f"{job.results} is not the file the job wrote (SHA-256 differs from its `outputs.{RESULT_OUTPUT}`)"
    return None


def evaluate(cat: ClientCatalogue, assessment, a_problems, results_dir, needs: dict, *, changed=None,
             decide_job: str = "decide", review_job: str = "human-review",
             require_fingerprints: bool = False) -> tuple[list[str], list[tuple]]:
    """Rows: (id, job, kind, status, findings that count, ok, findings as shown). `changed` (ci/client_results.py
    load_changed_lines) is needed for jobs that count new findings only; without it they count every finding.
    Result files are checked against their jobs' `result-sha256` outputs in `needs` (module docstring)."""
    d = decide(cat, assessment, a_problems)
    problems = list(d.problems)
    rows: list[tuple] = []
    for jid in d.run:
        job = cat.jobs[jid]
        state = (needs.get(job.job) or {}).get("result", "missing") if isinstance(needs.get(job.job), dict) \
            else "missing"
        kind = "baseline" if jid in d.baseline else "optional"
        findings, shown = None, "—"
        if state not in ("success", "failure"):
            status, ok, why = state, False, f"job {job.job} is {state!r}"
        elif job.format == "exit":
            status, ok, why = ("passed", True, "") if state == "success" else ("failed", False,
                                                                              f"job {job.job} failed")
        elif untrusted := result_untrusted(job, needs, result_path(results_dir, job), require_fingerprints):
            status, ok, why = "untrusted result", False, f"job {job.job}: {untrusted}"
        else:
            new_only = cat.counts_new_only(job) and changed is not None
            counted, problem = count_findings(result_path(results_dir, job), job.format,
                                              changed if new_only else None)
            total = findings = counted
            if new_only and counted is not None:
                total, findings = counted
                shown = f"{findings} new of {total}"
            elif counted is not None:
                shown = f"{findings}" + (" (all count: no diff)" if cat.counts_new_only(job) else "")
            if problem:
                status, ok, why = "no result", False, f"job {job.job}: {problem}"
            elif findings:
                status = "findings"
                ok = not cat.fail_on_findings
                why = f"job {job.job}: {findings} {'new ' if new_only else ''}finding(s)"
            elif state == "failure" and not total:
                status, ok, why = "error", False, f"job {job.job} failed and its report shows no findings"
            elif total:
                status, ok, why = "old findings only", True, ""
            else:
                status, ok, why = "passed", True, ""
        rows.append((jid, job.job, kind, status, findings, ok, shown))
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
    ap.add_argument("--diff", default="", help="git diff -U0 of the tree the jobs scanned (for findings = \"new\")")
    ap.add_argument("--require-fingerprints", action="store_true",
                    help="fail unless decide's hand-over and every result file match their jobs' SHA-256 outputs")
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
    changed, diff_problem = (None, "no --diff given") if not args.diff else load_changed_lines(args.diff)

    # decide's hand-over: trusted only as far as decide's own `handover` output vouches for it
    handover = parse_handover(job_outputs(needs, args.decide_job).get(HANDOVER_OUTPUT))
    fingerprinted = bool(handover) or args.require_fingerprints
    tampered: list[str] = []
    if fingerprinted:
        a_name = Path(args.assessment).name
        if a_name not in handover:
            assessment, a_problems = None, [f"{a_name} has no fingerprint in {args.decide_job}'s "
                                            f"`outputs.{HANDOVER_OUTPUT}`: not trusted"]
        elif sha256_file(Path(args.assessment)) != handover[a_name]:
            assessment, a_problems = None, [f"{a_name} is not the file {args.decide_job} wrote (SHA-256 differs "
                                            f"from its `outputs.{HANDOVER_OUTPUT}`)"]
        if args.diff:
            d_name = Path(args.diff).name
            if d_name not in handover:          # decide wrote none: a diff someone else uploaded is ignored
                changed, diff_problem = None, f"{args.decide_job} handed over no diff"
            elif sha256_file(Path(args.diff)) != handover[d_name]:
                changed, diff_problem = None, f"{d_name} is not the file {args.decide_job} wrote"
                tampered.append(f"{d_name} is not the file {args.decide_job} wrote (SHA-256 differs from its "
                                f"`outputs.{HANDOVER_OUTPUT}`)")
    problems, rows = evaluate(cat, assessment, a_problems, args.results, needs, changed=changed,
                              decide_job=args.decide_job, review_job=args.review_job,
                              require_fingerprints=args.require_fingerprints)
    problems = tampered + problems

    lines = ["## Change-intel gate", "", "| Job | Kind | Status | Findings | OK |", "|---|---|---|---|---|"]
    for _jid, job, kind, status, _findings, ok, shown in rows:
        lines.append(f"| `{job}` | {kind} | {status} | {shown} | {'✅' if ok else '❌'} |")
    lines.append("")
    if changed is None and any(cat.counts_new_only(cat.jobs[r[0]]) for r in rows):
        lines += [f"- ⚠️ every finding counts: the pull request's changed lines are unknown ({diff_problem})", ""]
    if not fingerprinted:
        lines += [f"- ⚠️ the hand-over is not fingerprinted ({args.decide_job} has no `outputs.{HANDOVER_OUTPUT}`): "
                  "a job of this run that runs the pull request's code could have replaced its files "
                  "(ci/github/client-pipeline-example.yml shows the fingerprint steps)", ""]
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
