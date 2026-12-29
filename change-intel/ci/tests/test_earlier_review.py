"""Accuracy-plan step 23.3: ci/earlier_review.py, and what decide, the gate and the example workflow do with it."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

import client_catalogue
import earlier_review
from client_gate import evaluate, trusted_earlier
from decide import decide

CI_DIR = Path(__file__).resolve().parents[1]
REPO = "acme/shop"
MARK = earlier_review.MARKER_JOB


def run(i, branch="feature", repo=REPO, prs=(7,), event="pull_request"):
    return {"id": i, "event": event, "head_branch": branch, "head_repository": {"full_name": repo},
            "pull_requests": [{"number": n} for n in prs]}


def job(name, conclusion, attempt=1):
    return {"name": name, "status": "completed", "conclusion": conclusion, "run_attempt": attempt,
            "html_url": f"https://github.example/{name}/{attempt}"}


def api(runs, jobs, calls=None):
    """A fake GitHub: `runs` for the workflow's run list, `jobs[run id]` for each run's jobs."""
    def get(path):
        if calls is not None:
            calls.append(path)
        if path == f"/repos/{REPO}/actions/runs/100":
            return {"id": 100, "workflow_id": 55}
        if path.startswith(f"/repos/{REPO}/actions/workflows/55/runs?"):
            assert "event=pull_request" in path and "branch=feature" in path
            return {"workflow_runs": runs}
        for i, js in jobs.items():
            if path == f"/repos/{REPO}/actions/runs/{i}/jobs?filter=all&per_page=100":
                return {"jobs": js}
        raise AssertionError(f"unexpected call {path}")
    return get


def collect(runs, jobs, attempt=1, **kw):
    return earlier_review.collect(REPO, 100, attempt, "feature", REPO, 7, api(runs, jobs, kw.pop("calls", None)), **kw)


def test_an_earlier_run_whose_marker_job_succeeded_requires_review():
    d = collect([run(100), run(90), run(80)], {90: [job("change-intel decide", "success")],
                                               80: [job(MARK, "success"), job("human-review", "cancelled")]})
    assert d["checked"] and d["review_required"] and d["runs_read"] == 2
    assert d["earlier"] == [{"run": 80, "attempt": 1, "url": f"https://github.example/{MARK}/1"}]
    assert "run 80, attempt 1" in earlier_review.reasons(d)[0]


@pytest.mark.parametrize("jobs", [
    [job(MARK, "skipped"), job("human-review", "skipped")],          # review was not required
    [job(MARK, "cancelled"), job("human-review", "cancelled")],      # cancelled before decide finished: says nothing
    [job("human-review", "success")],                                 # a workflow without the marker job
    [{"name": MARK, "status": "queued", "conclusion": None}],
])
def test_only_a_finished_marker_counts(jobs):
    d = collect([run(90)], {90: jobs})
    assert d["checked"] and not d["review_required"] and earlier_review.reasons(d) == []


def test_runs_of_another_branch_fork_event_or_pull_request_are_not_read():
    calls: list[str] = []
    others = [run(91, branch="other"), run(92, repo="mallory/shop"), run(93, event="push"), run(94, prs=(8,)),
              {"id": 95}, "odd"]
    d = collect(others, {}, calls=calls)
    assert d["checked"] and not d["review_required"] and d["runs_read"] == 0
    assert not [c for c in calls if "/jobs?" in c]


def test_a_fork_run_lists_no_pull_requests_and_still_counts():
    get = api([run(90, repo="fork/shop", prs=())], {90: [job(MARK, "success")]})
    d = earlier_review.collect(REPO, 100, 1, "feature", "fork/shop", 7, get)
    assert d["review_required"]


def test_a_rerun_reads_this_runs_earlier_attempts_only():
    jobs = {100: [job(MARK, "success", attempt=1), job(MARK, "success", attempt=2)]}
    assert collect([run(100)], jobs, attempt=1)["review_required"] is False       # first attempt: nothing earlier
    d = collect([run(100)], jobs, attempt=2)
    assert d["earlier"] == [{"run": 100, "attempt": 1, "url": f"https://github.example/{MARK}/1"}]


def test_the_newest_runs_are_read_up_to_the_limit():
    calls: list[str] = []
    collect([run(i) for i in (10, 30, 20)], {30: [], 20: []}, calls=calls, max_runs=2)
    assert [c.split("/runs/")[1].split("/")[0] for c in calls if "/jobs?" in c] == ["30", "20"]


@pytest.mark.parametrize("broken", ["no workflow", "no run list", "no job list", "raises"])
def test_no_answer_fails_safe(broken):
    def get(path):
        if broken == "raises":
            raise OSError("network is down")
        if path.endswith("/runs/100"):
            return {} if broken == "no workflow" else {"workflow_id": 55}
        if "/workflows/55/runs?" in path:
            return {} if broken == "no run list" else {"workflow_runs": [run(90)]}
        return {"message": "Not Found"}
    d = earlier_review.collect(REPO, 100, 1, "feature", REPO, 7, get)
    assert d["checked"] is False and d["problems"]
    assert "could not be read" in earlier_review.reasons(d)[0] and "review required" in earlier_review.reasons(d)[0]


def test_the_token_goes_to_https_only_and_never_follows_a_redirect():
    with pytest.raises(ValueError):
        earlier_review.github_get("/x", "t", "http://api.example")
    with pytest.raises(ValueError):
        earlier_review.github_get("/x", "t", "file:///etc")
    import urllib.error
    import urllib.request
    req = urllib.request.Request("https://api.example/x")
    with pytest.raises(urllib.error.HTTPError):
        earlier_review._NoRedirect().redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")


# ---------------------------------------------------------------- the file, next to the assessment

def write(tmp_path, data) -> Path:
    a = tmp_path / "assessment.json"
    a.write_text("{}", encoding="utf-8")
    (tmp_path / earlier_review.NAME).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return a


YES = {"schema": 1, "checked": True, "review_required": True, "earlier": [{"run": 80, "attempt": 1}], "problems": []}
NO = {"schema": 1, "checked": True, "review_required": False, "earlier": [], "problems": []}


def sha(tmp_path) -> str:
    return hashlib.sha256((tmp_path / earlier_review.NAME).read_bytes()).hexdigest()


def test_read_without_a_file_changes_nothing(tmp_path):
    assert earlier_review.read(tmp_path / "assessment.json") == []
    assert earlier_review.read(tmp_path / "assessment.json", {"assessment.json": "0" * 64}) == []


def test_read_the_answer_and_fail_safe_on_an_odd_file(tmp_path):
    assert earlier_review.read(write(tmp_path, NO)) == []
    assert "earlier run" in earlier_review.read(write(tmp_path, YES))[0]
    for odd in ("not json", "[]", '{"checked": true}', '{"checked": "yes", "review_required": false}'):
        assert "review required" in earlier_review.read(write(tmp_path, odd))[0], odd


def test_the_gate_trusts_the_file_only_as_far_as_decides_fingerprint(tmp_path):
    a = write(tmp_path, NO)
    good = {earlier_review.NAME: sha(tmp_path)}
    assert earlier_review.read(a, good) == []
    write(tmp_path, YES)                                  # decide said "no", someone swapped the file
    assert "not the file decide wrote" in earlier_review.read(a, good)[0]
    (tmp_path / earlier_review.NAME).unlink()             # decide handed one over, someone deleted it
    assert "missing" in earlier_review.read(a, good)[0]
    write(tmp_path, YES)                                  # decide wrote none: an uploaded file is ignored
    assert earlier_review.read(a, {}) == []
    needs = {"decide": {"result": "success", "outputs": {"handover": f"{earlier_review.NAME}={sha(tmp_path)}"}}}
    assert "earlier run" in trusted_earlier(a, needs, "decide")[0]


# ---------------------------------------------------------------- decide and the gate

CATALOGUE = """
schema = 1
[settings]
baseline = ["gitleaks"]
review_risk = "high"

[jobs.gitleaks]
job = "gitleaks"
format = "exit"
"""


def low():
    return {"schema": 1, "change_id": "x", "security_relevant": False, "risk_level": "low",
            "deterministic_floor": "none", "categories": [], "signals": [], "explanation": "",
            "tests": {"baseline": [], "added": []}, "human_review": False, "model": "none", "errors": []}


def catalogue(tmp_path):
    p = tmp_path / "catalogue.toml"
    p.write_text(CATALOGUE, encoding="utf-8")
    cat = client_catalogue.load(str(p))
    assert not cat.errors, cat.errors
    return cat


def test_decide_adds_the_review_and_nothing_else(tmp_path):
    cat = catalogue(tmp_path)
    plain = decide(cat, low(), [])
    sticky = decide(cat, low(), [], earlier=["an earlier run of this pull request required review (run 80)"])
    assert not plain.review_required and sticky.review_required
    assert sticky.review_reasons == ["an earlier run of this pull request required review (run 80)"]
    assert (sticky.risk, sticky.run, sticky.problems) == (plain.risk, plain.run, plain.problems)


def test_the_gate_needs_the_reviewer_when_an_earlier_run_did(tmp_path):
    cat = catalogue(tmp_path)
    needs = {"decide": {"result": "success"}, "gitleaks": {"result": "success"}, "human-review": {"result": "skipped"}}
    assert evaluate(cat, low(), [], tmp_path, needs)[0] == []
    problems = evaluate(cat, low(), [], tmp_path, needs, earlier=["an earlier run required review"])[0]
    assert len(problems) == 1 and "human review required" in problems[0] and "earlier run" in problems[0]
    needs["human-review"] = {"result": "success"}
    assert evaluate(cat, low(), [], tmp_path, needs, earlier=["an earlier run required review"])[0] == []


# ---------------------------------------------------------------- the example workflow

def test_the_example_workflow_asks_before_decide_marks_the_run_and_fingerprints_the_answer():
    text = (CI_DIR / "github" / "client-pipeline-example.yml").read_text(encoding="utf-8")
    wf = yaml.safe_load(text)
    jobs = wf["jobs"]
    steps = jobs["decide"]["steps"]
    names = [s.get("name", "") for s in steps]
    ask = names.index("Earlier runs of this pull request")
    assert ask < names.index("Decide")
    assert "continue-on-error" not in steps[ask]                       # no answer must not pass silently
    assert "earlier_review.py" in steps[ask]["run"] and "--run-attempt" in steps[ask]["run"]
    assert jobs["decide"]["permissions"] == {"contents": "read", "actions": "read"}
    fp = next(s for s in steps if s.get("id") == "fingerprint")
    assert earlier_review.NAME in fp["run"]
    marker, review = jobs["review-marker"], jobs["human-review"]
    assert marker["name"] == earlier_review.MARKER_JOB
    assert marker["if"] == review["if"] and marker["needs"] == review["needs"]
    assert marker["permissions"] == {} and "environment" not in marker
    assert "review-marker" not in jobs["gate"]["needs"]                # a record, not a check
