"""Accuracy-plan step 23.3: a review an earlier run asked for is not lost by running again.

    python ci/earlier_review.py --repo OWNER/REPO --run-id ID --run-attempt N --head-ref BRANCH \
        --head-repo OWNER/REPO --pr NUMBER --out earlier.json          (the token comes from GH_TOKEN)

Why. Every run assesses the change again, and the models do not always give the same risk: on the step 18 dev runs,
5 of the 84 cases labelled high or more needed review in some of their 3 runs only. So "re-run the jobs" or one more
push could make a required review go away. This script asks GitHub whether an earlier run of the same workflow on the
same pull request required review; `decide` and the gate then require it again, whatever today's assessment says. It
only adds a review (the hard rule: the AI can only add tests or raise risk), and it changes no risk, test or job.

What counts as "an earlier run required review". Not the `human-review` job: when a run is cancelled (a new push
with `cancel-in-progress`), GitHub reports the jobs it never started as `cancelled` too, so a cancelled `human-review`
does not say whether it was needed. The example workflow therefore has a marker job (`change-intel review required`)
with the same condition as `human-review` and no environment: it finishes in seconds, and a finished job keeps its
`success` when the run is cancelled later. Only a marker job with conclusion `success` counts. Earlier attempts of
this run ("re-run jobs") are read too.

Trust. The record is GitHub's own list of runs and jobs: a job of this run that runs the pull request's code cannot
change another run's jobs. `decide` fingerprints `earlier.json` with the rest of its hand-over; the gate reads it only
when that fingerprint matches, and a file decide listed that is missing or different requires review (fail closed).

Fail safe. Asked and no answer (network, token, an odd reply) -> review required, with the reason. No `earlier.json`
at all (a workflow copied before this step) -> nothing changes.

Limits. The pull request is known by its head branch and head repository: a new pull request from a new branch starts
fresh (a reviewer sees a new pull request). The newest 100 runs of the branch and at most `--max-runs` of them are read.
GitHub only; GitLab keeps an approval per merge request and resets it on a new commit (ci/gitlab_client.py).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ci_common import safe_console  # noqa: E402

NAME = "earlier.json"
MARKER_JOB = "change-intel review required"     # the marker job's `name:` in the workflow
API = "https://api.github.com"
MAX_RUNS = 30


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token is never sent to another address: a redirect is an error (and so: review required)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl[:80]} refused", headers, fp)


def github_get(path: str, token: str, api: str = API, timeout: float = 20):
    """GET api + path as JSON. https only (http for localhost, for tests); no redirects."""
    url = api.rstrip("/") + path
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1")):
        raise ValueError("the GitHub API address must be https")
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "X-GitHub-Api-Version": "2022-11-28",
                                               **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def same_pull_request(run: dict, head_ref: str, head_repo: str, pr: int | None) -> bool:
    """A run of this pull request: a pull_request run of the same head branch and head repository; when GitHub lists
    the run's pull requests (it does not for forks) and ours is known, ours must be among them."""
    if not isinstance(run, dict) or run.get("event") != "pull_request" or run.get("head_branch") != head_ref:
        return False
    repo = (run.get("head_repository") or {}).get("full_name") if isinstance(run.get("head_repository"), dict) else None
    if not isinstance(repo, str) or repo.lower() != head_repo.lower():
        return False
    prs = run.get("pull_requests")
    numbers = {_int(p.get("number")) for p in prs if isinstance(p, dict)} if isinstance(prs, list) else set()
    return not numbers or pr is None or pr in numbers


def marker_hits(jobs: list, run_id: int, this_run: int, this_attempt: int, marker: str = MARKER_JOB) -> list[dict]:
    """The marker jobs that finished with success in one run's job list (every attempt). In this run only the
    attempts before this one count."""
    hits = []
    for j in jobs if isinstance(jobs, list) else []:
        if not isinstance(j, dict) or j.get("name") != marker or j.get("conclusion") != "success":
            continue
        attempt = _int(j.get("run_attempt")) or 1
        if run_id == this_run and attempt >= this_attempt:
            continue
        hits.append({"run": run_id, "attempt": attempt, "url": str(j.get("html_url") or "")[:300]})
    return hits


def collect(repo: str, run_id: int, run_attempt: int, head_ref: str, head_repo: str, pr: int | None, get,
            max_runs: int = MAX_RUNS, marker: str = MARKER_JOB) -> dict:
    """Ask GitHub (through `get(path) -> JSON`) and build earlier.json's content. Never raises: a problem is
    recorded and `checked` is false, which requires review."""
    out: dict = {"schema": 1, "checked": False, "review_required": False, "marker": marker, "runs_read": 0,
                 "earlier": [], "problems": []}
    try:
        this = get(f"/repos/{repo}/actions/runs/{run_id}")
        workflow = _int(this.get("workflow_id")) if isinstance(this, dict) else None
        if workflow is None:
            raise ValueError("this run has no workflow_id")
        q = urllib.parse.urlencode({"event": "pull_request", "branch": head_ref, "per_page": 100})
        listed = get(f"/repos/{repo}/actions/workflows/{workflow}/runs?{q}")
        runs = listed.get("workflow_runs") if isinstance(listed, dict) else None
        if not isinstance(runs, list):
            raise ValueError("the list of runs has no workflow_runs")
        ids = [i for r in runs if same_pull_request(r, head_ref, head_repo, pr)
               and (i := _int(r.get("id"))) is not None and i != run_id]
        ids = sorted(set(ids), reverse=True)[:max_runs]
        if run_attempt > 1:
            ids.insert(0, run_id)                       # this run's earlier attempts
        for i in ids:
            jobs = get(f"/repos/{repo}/actions/runs/{i}/jobs?filter=all&per_page=100")
            if not isinstance(jobs, dict) or not isinstance(jobs.get("jobs"), list):
                raise ValueError(f"run {i}: the list of jobs has no jobs")
            out["earlier"] += marker_hits(jobs["jobs"], i, run_id, run_attempt, marker)
            out["runs_read"] += 1
        out["checked"] = True
        out["review_required"] = bool(out["earlier"])
        out["earlier"] = out["earlier"][:20]
    except Exception as exc:   # network, token, an odd reply: say so and fail safe (checked stays false)
        out["problems"].append(f"{type(exc).__name__}: {str(exc)[:200]}")
    return out


def reasons(data) -> list[str]:
    """Review reasons from earlier.json's content ([] = nothing to add). Anything odd requires review."""
    if not isinstance(data, dict) or not isinstance(data.get("checked"), bool) \
            or not isinstance(data.get("review_required"), bool):
        return [f"{NAME} cannot be read: review required (plan step 23.3 fails safe)"]
    if not data["checked"]:
        why = "; ".join(str(p)[:200] for p in (data.get("problems") or [])[:2]) or "no answer"
        return [f"the earlier runs of this pull request could not be read ({why}): review required"]
    if data["review_required"]:
        first = (data.get("earlier") or [{}])[0]
        where = f"run {first.get('run')}, attempt {first.get('attempt')}" if isinstance(first, dict) and first else \
            "an earlier run"
        return [f"an earlier run of this pull request required review ({where}): running again or pushing again "
                f"does not remove it"]
    return []


def read(assessment_path: str | Path, handover: dict[str, str] | None = None) -> list[str]:
    """Review reasons from earlier.json next to the assessment. Without the file: none (a workflow without this
    step). With `handover` (decide's fingerprints, the gate): a file decide did not list is ignored (someone else
    uploaded it); a file decide listed that is missing or different requires review."""
    p = Path(assessment_path).parent / NAME
    listed = handover.get(NAME) if handover is not None else None
    try:
        raw = p.read_bytes()
    except OSError:
        return [f"{NAME} is missing though decide handed it over: review required"] if listed else []
    if handover is not None:
        if not listed:
            return []
        if hashlib.sha256(raw).hexdigest() != listed:
            return [f"{NAME} is not the file decide wrote (SHA-256 differs): review required"]
    try:
        return reasons(json.loads(raw))
    except ValueError:
        return reasons(None)


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Did an earlier run of this pull request require review? (GitHub)")
    ap.add_argument("--repo", required=True, help="OWNER/REPO of the workflow run")
    ap.add_argument("--run-id", required=True, type=int)
    ap.add_argument("--run-attempt", type=int, default=1)
    ap.add_argument("--head-ref", required=True, help="the pull request's head branch")
    ap.add_argument("--head-repo", required=True, help="OWNER/REPO of the head branch (a fork's for a fork PR)")
    ap.add_argument("--pr", type=int)
    ap.add_argument("--max-runs", type=int, default=MAX_RUNS)
    ap.add_argument("--marker", default=MARKER_JOB, help="the marker job's name")
    ap.add_argument("--api", default=os.environ.get("GITHUB_API_URL") or API)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    data = collect(args.repo, args.run_id, max(1, args.run_attempt), args.head_ref, args.head_repo, args.pr,
                   lambda path: github_get(path, token, args.api), max(1, args.max_runs), args.marker)
    Path(args.out).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    for r in reasons(data):
        print(r)
    if not reasons(data):
        print(f"no earlier run of this pull request required review ({data['runs_read']} run(s) read)")
    return 0                      # the answer is in the file; a failed lookup already requires review there


if __name__ == "__main__":
    sys.exit(main())
