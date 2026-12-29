"""The gate for a client pipeline: the one required check when the agent decides on the client's own jobs.

    python ci/client_gate.py --catalogue CLIENT_CATALOGUE --assessment assessment.json --results DIR
                             --needs-json "$NEEDS" [--diff changes.diff] [--require-fingerprints]
                             [--decide-job decide] [--review-job human-review] [--check JOB=PATH ...]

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

change-intel's own checks (`--check JOB=PATH`, optional: the merge check of ci/run_merge.py and the dependency check
of ci/run_deps.py, each run by its own job in the client's workflow) are not catalogue jobs. Their review rules stay
in those scripts; the gate reads each report's `review_required`:

    check job not success, report missing / unreadable / not the file the job wrote   fail
    report says review_required                              the review job must be success, as above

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
import earlier_review  # noqa: E402
import shadow  # noqa: E402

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


def file_untrusted(job: str, name: str, needs: dict, path: Path, require: bool) -> str | None:
    """Why the file `name` of job `job` cannot be trusted, or None. A missing file is left to the caller."""
    if not path.is_file():
        return None
    want = str(job_outputs(needs, job).get(RESULT_OUTPUT) or "").strip().lower()
    if not want:
        if not require:
            return None
        return (f"{name} has no fingerprint (the job's `outputs.{RESULT_OUTPUT}` is empty): another job of "
                "the run may have uploaded it")
    if not _SHA256.match(want):
        return f"`outputs.{RESULT_OUTPUT}` is not a SHA-256"
    if sha256_file(path) != want:
        return f"{name} is not the file the job wrote (SHA-256 differs from its `outputs.{RESULT_OUTPUT}`)"
    return None


def result_untrusted(job, needs: dict, path: Path, require: bool) -> str | None:
    """Why a catalogue job's result file cannot be trusted, or None. A missing file is left to count_findings."""
    return file_untrusted(job.job, job.results, needs, path, require)


def read_checks(items: list[str], needs: dict, require: bool) -> tuple[list[str], list[str], list[tuple]]:
    """change-intel's own checks (`--check JOB=PATH`: the merge check, ci/run_merge.py, and the dependency check,
    ci/run_deps.py) -> (review reasons, problems, table rows). Their review rules are the scripts' own; the gate
    only reads `review_required` and `reasons`. Fail closed: the job did not succeed, its report is missing,
    unreadable or not the file the job wrote."""
    reasons: list[str] = []
    problems: list[str] = []
    rows: list[tuple] = []
    for item in items:
        job, _, path_s = item.partition("=")
        job = job.strip()
        if not job or not path_s:
            problems.append(f"bad --check {item!r} (expected JOB=PATH)")
            continue
        path = Path(path_s)
        state = (needs.get(job) or {}).get("result", "missing") if isinstance(needs.get(job), dict) else "missing"
        status, why = "passed", ""
        if state != "success":
            status, why = state, f"job {job} is {state!r}"
        elif untrusted := file_untrusted(job, path.name, needs, path, require):
            status, why = "untrusted result", f"job {job}: {untrusted}"
        else:
            try:
                r = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                r = None
            if not isinstance(r, dict) or not isinstance(r.get("review_required"), bool):
                status, why = "no result", f"job {job}: no readable report ({path.name})"
            elif r["review_required"]:
                status = "review required"
                got = [str(x)[:200] for x in (r.get("reasons") or ["review required"])][:10]
                reasons += [f"{job}: {x}" for x in got]
        rows.append((job, job, "change-intel check", status, None, not why, "—"))
        if why:
            problems.append(why)
    return reasons, problems, rows


def evaluate(cat: ClientCatalogue, assessment, a_problems, results_dir, needs: dict, *, changed=None,
             decide_job: str = "decide", review_job: str = "human-review",
             require_fingerprints: bool = False, checks: list[str] | tuple = (),
             advisory: bool = False, answers: dict[str, dict] | None = None,
             earlier: list[str] | None = None) -> tuple[list[str], list[tuple]]:
    """Rows: (id, job, kind, status, findings that count, ok, findings as shown). `changed` (ci/client_results.py
    load_changed_lines) is needed for jobs that count new findings only; without it they count every finding.
    Result files are checked against their jobs' `result-sha256` outputs in `needs` (module docstring).
    `checks`: change-intel's own check reports, `JOB=PATH` (read_checks); a review they ask for needs the review job.
    `advisory`: check every catalogue job whatever the catalogue's selection (a pipeline that runs them all: GitLab).
    `earlier`: review reasons from decide's earlier.json (trusted_earlier; plan step 23.3)."""
    d = decide(cat, assessment, a_problems, "advisory" if advisory else None, answers, earlier)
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
    check_reasons, check_problems, check_rows = read_checks(list(checks), needs, require_fingerprints)
    rows += check_rows
    problems += check_problems
    review_reasons = (list(d.review_reasons) if d.review_required else []) + check_reasons
    if d.review_required or check_reasons:
        rs = (needs.get(review_job) or {}).get("result", "missing") if isinstance(needs.get(review_job), dict) \
            else "missing"
        if rs != "success":
            problems.append(f"human review required ({'; '.join(review_reasons[:3])}) but job {review_job} "
                            f"is {rs!r}")
    return problems, rows


def check_handover(assessment_path, diff_path, assessment, a_problems, changed, diff_problem, needs: dict,
                   decide_job: str, require: bool):
    """decide's hand-over, trusted only as far as decide's own `handover` output vouches for it (module docstring).
    Returns (assessment, a_problems, changed, diff_problem, tampered, fingerprinted); also used by
    ci/client_comment.py, so the PR comment never shows a file the gate would not trust."""
    handover = parse_handover(job_outputs(needs, decide_job).get(HANDOVER_OUTPUT))
    fingerprinted = bool(handover) or require
    tampered: list[str] = []
    if fingerprinted:
        a_name = Path(assessment_path).name
        if a_name not in handover:
            assessment, a_problems = None, [f"{a_name} has no fingerprint in {decide_job}'s "
                                            f"`outputs.{HANDOVER_OUTPUT}`: not trusted"]
        elif sha256_file(Path(assessment_path)) != handover[a_name]:
            assessment, a_problems = None, [f"{a_name} is not the file {decide_job} wrote (SHA-256 differs "
                                            f"from its `outputs.{HANDOVER_OUTPUT}`)"]
        if diff_path:
            d_name = Path(diff_path).name
            if d_name not in handover:          # decide wrote none: a diff someone else uploaded is ignored
                changed, diff_problem = None, f"{decide_job} handed over no diff"
            elif sha256_file(Path(diff_path)) != handover[d_name]:
                changed, diff_problem = None, f"{d_name} is not the file {decide_job} wrote"
                tampered.append(f"{d_name} is not the file {decide_job} wrote (SHA-256 differs from its "
                                f"`outputs.{HANDOVER_OUTPUT}`)")
    return assessment, a_problems, changed, diff_problem, tampered, fingerprinted


def trusted_answers(assessment_path, needs: dict, decide_job: str) -> dict[str, dict]:
    """ci/shadow.py's answers, only when decide's own fingerprints vouch for the file: a skip rests on it."""
    return shadow.read(assessment_path, parse_handover(job_outputs(needs, decide_job).get(HANDOVER_OUTPUT)))


def trusted_earlier(assessment_path, needs: dict, decide_job: str) -> list[str]:
    """ci/earlier_review.py's review reasons (plan step 23.3), read against decide's own fingerprints: a file decide
    did not list is ignored, one it listed that is missing or different requires review."""
    return earlier_review.read(assessment_path, parse_handover(job_outputs(needs, decide_job).get(HANDOVER_OUTPUT)))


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
    ap.add_argument("--advisory", action="store_true",
                    help="check every catalogue job, whatever settings.selection says (stricter; the GitLab adapter)")
    ap.add_argument("--decide-job", default="decide")
    ap.add_argument("--review-job", default="human-review")
    ap.add_argument("--check", action="append", default=[], metavar="JOB=PATH",
                    help="report of change-intel's merge check (ci/run_merge.py) or dependency check "
                         "(ci/run_deps.py) written by job JOB; repeatable")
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

    assessment, a_problems, changed, diff_problem, tampered, fingerprinted = check_handover(
        args.assessment, args.diff, assessment, a_problems, changed, diff_problem, needs, args.decide_job,
        args.require_fingerprints)
    problems, rows = evaluate(cat, assessment, a_problems, args.results, needs, changed=changed,
                              decide_job=args.decide_job, review_job=args.review_job,
                              require_fingerprints=args.require_fingerprints, checks=args.check,
                              advisory=args.advisory,
                              answers=trusted_answers(args.assessment, needs, args.decide_job),
                              earlier=trusted_earlier(args.assessment, needs, args.decide_job))
    problems = tampered + problems

    lines = ["## Change-intel gate", "", "| Job | Kind | Status | Findings | OK |", "|---|---|---|---|---|"]
    for _jid, job, kind, status, _findings, ok, shown in rows:
        lines.append(f"| `{job}` | {kind} | {status} | {shown} | {'✅' if ok else '❌'} |")
    lines.append("")
    if changed is None and any(cat.counts_new_only(job) for job in cat.jobs.values()):   # check rows are not catalogue jobs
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
