"""ci/advisory_report.py: what enforcing the selection rule would have changed, from past advisory runs."""

from __future__ import annotations

import io
import json
import tomllib
import zipfile

import client_catalogue
import advisory_report

CAT = """
schema = 1
[settings]
baseline = ["gitleaks"]
findings = "new"
[jobs.gitleaks]
results = "gitleaks.sarif"
[jobs.snyk]
results = "snyk.sarif"
[jobs.zap]
format = "exit"
"""
REPO = "acme/app"


def cat():
    return client_catalogue.parse(tomllib.loads(CAT))


def zipped(files: dict[str, str]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return b.getvalue()


def sarif(n, uri="app.py", line=3):
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [
        {"ruleId": f"r{i}", "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]} for i in range(n)]}]})


DIFF = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -3,0 +3,1 @@\n+x = 1\n"


def run_data(rid, would, snyk_n=0, zap="success", gitleaks_n=0, problems=None, decision=True):
    arts = {}
    if decision:
        arts["change-intel-decision"] = zipped({"decision.json": json.dumps(
            {"risk": "low", "run": ["gitleaks", "snyk", "zap"], "would_run": would, "problems": problems or []}),
            "changes.diff": DIFF})
    arts["change-intel-result-gitleaks"] = zipped({"gitleaks.sarif": sarif(gitleaks_n)})
    arts["change-intel-result-snyk"] = zipped({"snyk.sarif": sarif(snyk_n)})
    jobs = [{"name": "gitleaks", "conclusion": "success", "started_at": "2026-12-01T00:00:00Z",
             "completed_at": "2026-12-01T00:01:00Z"},
            {"name": "snyk", "conclusion": "failure" if snyk_n else "success", "started_at": "2026-12-01T00:00:00Z",
             "completed_at": "2026-12-01T00:03:00Z"},
            {"name": "zap", "conclusion": zap, "started_at": "2026-12-01T00:00:00Z",
             "completed_at": "2026-12-01T00:10:00Z"}]
    run = {"id": rid, "html_url": f"https://github.com/{REPO}/actions/runs/{rid}", "head_branch": f"b{rid}",
           "pull_requests": [{"number": rid}]}
    return run, arts, jobs


def fake_gh(runs):
    """gh api for a list of (run, artifacts, jobs)."""
    ids = {}
    for run, arts, _ in runs:
        for i, name in enumerate(arts):
            ids[run["id"] * 100 + i] = arts[name]

    def gh(args):
        path = args[1]
        if "/workflows/" in path:
            return json.dumps({"workflow_runs": [r for r, _, _ in runs]}).encode()
        for run, arts, jobs in runs:
            rid = run["id"]
            if path.startswith(f"repos/{REPO}/actions/runs/{rid}/artifacts"):
                return json.dumps({"artifacts": [{"id": rid * 100 + i, "name": n, "expired": False}
                                                 for i, n in enumerate(arts)]}).encode()
            if path.startswith(f"repos/{REPO}/actions/runs/{rid}/jobs"):
                return json.dumps({"jobs": jobs}).encode()
        for aid, blob in ids.items():
            if path == f"repos/{REPO}/actions/artifacts/{aid}/zip":
                return blob
        raise RuntimeError(f"unexpected {path}")
    return gh


def test_nothing_missed_and_minutes_saved():
    runs = [run_data(1, {"gitleaks": "baseline"}), run_data(2, {"gitleaks": "baseline", "snyk": "policy"}, snyk_n=1)]
    out = advisory_report.collect(fake_gh(runs), REPO, "security.yml", cat(), 10)
    s = advisory_report.summarise(cat(), out)
    assert s["readable"] == 2 and s["prs"] == 2 and s["misses"] == []
    assert s["jobs"]["snyk"] == {"runs": 2, "would_skip": 1, "missed": 0, "unknown_when_skipped": 0,
                                 "found_when_run": 1, "minutes_saved": 3.0, "baseline": False}
    assert s["unknown"] == []
    assert s["jobs"]["zap"]["would_skip"] == 2 and s["minutes_saved"] == 23.0


def test_a_skipped_job_that_found_something_is_a_miss():
    runs = [run_data(7, {"gitleaks": "baseline"}, snyk_n=2, zap="failure")]
    s = advisory_report.summarise(cat(), advisory_report.collect(fake_gh(runs), REPO, "security.yml", cat(), 10))
    assert {(m["job"], m["found"], m["failed"]) for m in s["misses"]} == {("snyk", 2, False), ("zap", None, True)}
    text = advisory_report.render(REPO, s)
    assert "**2 finding(s) missed**" in text and "### What enforcement would have missed" in text


def test_only_new_findings_count_when_the_catalogue_says_so():
    run, arts, jobs = run_data(3, {"gitleaks": "baseline"})
    arts["change-intel-result-snyk"] = zipped({"snyk.sarif": sarif(4, uri="old.py")})   # not in the diff
    s = advisory_report.summarise(cat(), advisory_report.collect(fake_gh([(run, arts, jobs)]), REPO, "s.yml",
                                                                 cat(), 10))
    assert s["misses"] == []


def test_runs_without_a_usable_decision_are_not_counted():
    runs = [run_data(4, {}, decision=False), run_data(5, {"gitleaks": "baseline"}, problems=["catalogue: x"])]
    s = advisory_report.summarise(cat(), advisory_report.collect(fake_gh(runs), REPO, "security.yml", cat(), 10))
    assert s["readable"] == 0 and len(s["not_readable"]) == 2


def test_zip_members_are_read_by_name_never_extracted():
    z = zipped({"../../evil/decision.json": "{}", "x/decision.json": '{"a": 1}'})
    assert advisory_report.read_zip(z, "decision.json") in (b"{}", b'{"a": 1}')
    assert advisory_report.read_zip(b"not a zip", "decision.json") is None
    assert advisory_report.read_zip(z, "nope.json") is None


SHA = "a" * 40
WF = """name: security
on: pull_request
jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps: []
  snyk:
    name: "Snyk scan"   # display name: the runs API reports this, not the key
    runs-on: ubuntu-latest
    steps: []
  zap:
    name: ZAP ${{ matrix.target }}
    strategy:
      matrix:
        target: [api, web]
    runs-on: ubuntu-latest
    steps: []
"""


def with_workflow(gh, text=WF):
    """fake_gh plus the workflow file at the run's commit (contents API)."""
    import base64

    def wrapped(args):
        if args[1] == f"repos/{REPO}/contents/.github/workflows/security.yml?ref={SHA}":
            return json.dumps({"content": base64.b64encode(text.encode()).decode()}).encode()
        return gh(args)
    return wrapped


def named(rid, would, *, snyk_n=0, snyk_concl=None, zap=("success", "success")):
    """A run whose API job names are display names: `Snyk scan`, `ZAP api`, `ZAP web`."""
    run, arts, jobs = run_data(rid, would, snyk_n=snyk_n)
    run.update(path=".github/workflows/security.yml", head_sha=SHA)
    jobs[1]["name"] = "Snyk scan"
    if snyk_concl is not None:
        jobs[1]["conclusion"] = snyk_concl
    z = jobs.pop(2)
    for target, concl in zip(("api", "web"), zap):
        jobs.append({**z, "name": f"ZAP {target}", "conclusion": concl})
    return run, arts, jobs


def report(runs, gh_wrap=with_workflow):
    out = advisory_report.collect(gh_wrap(fake_gh(runs)), REPO, "security.yml", cat(), 10)
    return advisory_report.summarise(cat(), out)


def test_jobs_are_matched_by_their_display_name():
    # snyk (would skip) failed with 2 findings and one ZAP matrix leg failed: both are misses, minutes counted
    s = report([named(8, {"gitleaks": "baseline"}, snyk_n=2, zap=("success", "failure"))])
    assert {(m["job"], m["found"], m["failed"]) for m in s["misses"]} == {("snyk", 2, False), ("zap", None, True)}
    assert s["jobs"]["snyk"]["minutes_saved"] == 3.0 and s["jobs"]["zap"]["minutes_saved"] == 20.0
    assert s["unknown"] == []


def test_without_the_workflow_file_a_named_job_is_unknown_not_clean():
    s = report([named(9, {"gitleaks": "baseline"}, zap=("failure", "success"))], gh_wrap=lambda gh: gh)
    assert s["misses"] == []                                 # the ZAP failure cannot be seen...
    assert {u["job"] for u in s["unknown"]} == {"snyk", "zap"}   # ...so both named jobs are unknown, never clean
    assert "nothing missed among the results that could be read" in advisory_report.render(REPO, s)


def test_an_unreadable_result_is_unknown_not_clean():
    run, arts, jobs = run_data(10, {"gitleaks": "baseline"})
    del arts["change-intel-result-snyk"]                     # expired or never uploaded; the job itself succeeded
    s = report([(run, arts, jobs)], gh_wrap=lambda gh: gh)
    assert s["misses"] == [] and [(u["job"], u["why"]) for u in s["unknown"]] == [("snyk", "no readable result")]
    assert s["jobs"]["snyk"]["unknown_when_skipped"] == 1
    text = advisory_report.render(REPO, s)
    assert "**nothing missed**" not in text and "1 skipped job run(s) with no readable result" in text


def test_an_unfinished_job_is_unknown_not_clean():
    run, arts, jobs = run_data(11, {"gitleaks": "baseline"})
    jobs[2]["conclusion"] = None                             # ZAP still running
    s = report([(run, arts, jobs)], gh_wrap=lambda gh: gh)
    assert [(u["job"], u["why"]) for u in s["unknown"]] == [("zap", "job not found in the run, or not finished")]


def test_workflow_job_names():
    assert advisory_report.workflow_job_names(WF) == {"snyk": "Snyk scan", "zap": "ZAP ${{ matrix.target }}"}


def test_cli(tmp_path):
    c = tmp_path / "catalogue.toml"
    c.write_text(CAT, encoding="utf-8")
    runs = [run_data(1, {"gitleaks": "baseline"})]
    out, js = tmp_path / "r.md", tmp_path / "r.json"
    rc = advisory_report.main(["--repo", REPO, "--catalogue", str(c), "--out", str(out), "--json", str(js)],
                              gh=fake_gh(runs))
    assert rc == 0 and "nothing missed" in out.read_text(encoding="utf-8")
    assert json.loads(js.read_text(encoding="utf-8"))["readable"] == 1
    assert advisory_report.main(["--repo", "bad repo", "--catalogue", str(c)], gh=fake_gh(runs)) == 2
