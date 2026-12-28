"""GitLab CI adapter: ci/gitlab_client.py against a fake GitLab API, and ci/gitlab/client-pipeline-example.yml."""

from __future__ import annotations

import email.message
import io
import json
import shutil
import urllib.error
import urllib.parse
import zipfile
from pathlib import Path

import pytest

from conftest import CI_DIR, FIXTURES

import gitlab_client

WORKFLOW = CI_DIR / "gitlab" / "client-pipeline-example.yml"
API = "https://gitlab.example.com/api/v4"

CATALOGUE = """
schema = 1
[settings]
baseline = ["gitleaks"]
findings = "new"
[jobs.gitleaks]
results = "gitleaks.sarif"
[jobs.bandit]
results = "bandit.sarif"
categories = ["authorization", "input_handling"]
[jobs.tests]
job = "unit-tests"
format = "exit"
"""


def sarif(n: int, uri: str = "app.py", line: int = 3) -> bytes:
    res = [{"ruleId": f"r{i}", "message": {"text": "m"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]}
           for i in range(n)]
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": res}]}).encode()


def zipped(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class FakeGitLab:
    """Routes by path; records every request (method, url, token header, body)."""

    def __init__(self, jobs: list[dict], artifacts: dict[int, bytes], *, author="dev", approvers=(),
                 notes=None, redirect_artifacts: bool = False):
        self.jobs, self.artifacts = jobs, artifacts
        self.author, self.approvers = author, list(approvers)
        self.notes = notes if notes is not None else []
        self.redirect = redirect_artifacts
        self.calls: list[tuple] = []
        self.bridges, self.child = [], []
        self.pushes: list[str] = []
        self.approved_at: str | None = None

    def __call__(self, req, timeout=None):
        url = req.full_url
        parts = urllib.parse.urlsplit(url)
        path, q = parts.path, urllib.parse.parse_qs(parts.query)
        body = json.loads(req.data) if req.data else None
        self.calls.append((req.get_method(), url, req.get_header("Private-token"), body))
        if parts.netloc == "storage.example.net":
            return Resp(self.artifacts[int(q["job"][0])])
        assert parts.netloc == "gitlab.example.com"
        p = path.removeprefix("/api/v4/")
        if p == "projects/42/pipelines/7/jobs":
            page = int(q.get("page", ["1"])[0])
            return Resp(json.dumps(self.jobs if page == 1 else []).encode())
        if p == "projects/42/pipelines/7/bridges":
            return Resp(json.dumps(self.bridges).encode())
        if p == "projects/42/pipelines/8/jobs":
            return Resp(json.dumps(self.child).encode())
        if p.startswith("projects/42/jobs/") and p.endswith("/artifacts"):
            jid = int(p.split("/")[3])
            if self.redirect:
                hdrs = email.message.Message()
                hdrs["Location"] = f"https://storage.example.net/a.zip?job={jid}"
                raise urllib.error.HTTPError(url, 302, "Found", hdrs, None)
            if jid not in self.artifacts:
                raise urllib.error.HTTPError(url, 404, "Not Found", email.message.Message(), None)
            return Resp(self.artifacts[jid])
        if p == "projects/42/merge_requests/5":
            return Resp(json.dumps({"iid": 5, "author": {"username": self.author}}).encode())
        if p == "projects/42/merge_requests/5/approvals":
            return Resp(json.dumps({"approved_by": [{"user": {"username": u}, "approved_at": self.approved_at} for u in self.approvers]}).encode())
        if p == "projects/42/merge_requests/5/versions":
            return Resp(json.dumps([{"created_at": t} for t in self.pushes]).encode())
        if p == "user":
            return Resp(json.dumps({"id": 99, "username": "change-intel-bot"}).encode())
        if p == "projects/42/merge_requests/5/notes":
            if req.get_method() == "POST":
                self.notes.append({"id": len(self.notes) + 1, "body": body["body"], "author": {"id": 99}})
                return Resp(b"{}")
            return Resp(json.dumps(self.notes).encode())
        if p.startswith("projects/42/merge_requests/5/notes/") and req.get_method() == "PUT":
            nid = int(p.rsplit("/", 1)[1])
            next(n for n in self.notes if n["id"] == nid)["body"] = body["body"]
            return Resp(b"{}")
        raise AssertionError(f"unexpected request {url}")


ENV = {"CI_API_V4_URL": API, "CI_PROJECT_ID": "42", "CI_PIPELINE_ID": "7", "CI_JOB_NAME": "change-intel-gate",
       "CI_MERGE_REQUEST_IID": "5", "CHANGE_INTEL_GITLAB_TOKEN": "glpat-test"}


def job(jid: int, name: str, status: str = "success", artifacts: bool = True) -> dict:
    return {"id": jid, "name": name, "status": status, "artifacts_file": {"filename": "a.zip"} if artifacts else None}


def decision_zip(fixture: str = "none.json", diff: str | None = "") -> bytes:
    files = {"change-intel-decision/assessment.json": (FIXTURES / fixture).read_bytes()}
    if diff is not None:
        files["change-intel-decision/changes.diff"] = diff.encode()
    return zipped(files)


def pipeline(fixture="none.json", gitleaks=sarif(0), bandit=sarif(0), states=None, diff=""):
    states = states or {}
    jobs = [job(1, "change-intel-decide", states.get("decide", "success")),
            job(2, "gitleaks", states.get("gitleaks", "success")),
            job(3, "bandit", states.get("bandit", "success")),
            job(4, "unit-tests", states.get("unit-tests", "success"), artifacts=False),
            job(9, "change-intel-gate", "running", artifacts=False)]
    arts = {1: decision_zip(fixture, diff), 2: zipped({"gitleaks.sarif": gitleaks}),
            3: zipped({"bandit.sarif": bandit})}
    return jobs, arts


def run(tmp_path, fake, *extra, env=None):
    cat = tmp_path / "catalogue.toml"
    cat.write_text(CATALOGUE, encoding="utf-8")
    argv = ["gate", "--catalogue", str(cat), "--work", str(tmp_path / "w"), *extra]
    return gitlab_client.main(argv, env=env or dict(ENV), opener=fake)


def test_clean_pipeline_passes(tmp_path, capsys):
    fake = FakeGitLab(*pipeline())
    assert run(tmp_path, fake) == 0
    out = capsys.readouterr().out
    assert "all required checks passed" in out and "not fingerprinted" not in out
    assert (tmp_path / "w" / "gate.md").read_text(encoding="utf-8").startswith(gitlab_client.MARKER)


@pytest.mark.parametrize("name, state", [("gitleaks", "canceled"), ("unit-tests", "failed"),
                                         ("decide", "failed"), ("bandit", "manual")])
def test_a_job_that_did_not_succeed_fails(tmp_path, name, state):
    fake = FakeGitLab(*pipeline(states={name: state}))
    assert run(tmp_path, fake) == 1


def test_findings_fail_and_old_findings_do_not(tmp_path):
    diff = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -2,0 +3,1 @@\n+x = 1\n"
    assert run(tmp_path, FakeGitLab(*pipeline(bandit=sarif(1), states={"bandit": "failed"}, diff=diff))) == 1
    shutil.rmtree(tmp_path / "w")
    old = sarif(1, line=40)
    assert run(tmp_path, FakeGitLab(*pipeline(bandit=old, states={"bandit": "failed"}, diff=diff))) == 0


def test_a_result_is_read_only_from_its_own_jobs_archive(tmp_path):
    jobs, arts = pipeline()
    arts[3] = zipped({"other.txt": b"x"})                                 # bandit uploaded nothing usable
    arts[2] = zipped({"gitleaks.sarif": sarif(0), "bandit.sarif": sarif(0)})  # gitleaks tries to stand in for it
    assert run(tmp_path, FakeGitLab(jobs, arts)) == 1


def test_missing_assessment_fails_closed(tmp_path):
    jobs, arts = pipeline()
    arts[1] = zipped({"change-intel-decision/changes.diff": b""})
    assert run(tmp_path, FakeGitLab(jobs, arts)) == 1


@pytest.mark.parametrize("approvers, reviewers, code", [
    ((), "", 1), (("dev",), "", 1), (("lead",), "", 0), (("lead",), "sec1,sec2", 1), (("dev", "sec2"), "sec1,sec2", 0)])
def test_review_needs_an_approval_from_someone_else(tmp_path, approvers, reviewers, code):
    fake = FakeGitLab(*pipeline(fixture="high.json"), author="dev", approvers=approvers)
    extra = ["--reviewers", reviewers] if reviewers else []
    assert run(tmp_path, fake, *extra) == code


def test_reviewers_from_the_ci_variable(tmp_path):
    fake = FakeGitLab(*pipeline(fixture="high.json"), approvers=("lead",))
    assert run(tmp_path, fake, env={**ENV, "CHANGE_INTEL_REVIEWERS": "sec1"}) == 1


def test_check_reports_come_from_the_check_job(tmp_path):
    jobs, arts = pipeline()
    jobs.append(job(5, "change-intel-deps"))
    report = {"review_required": True, "reasons": ["pyyaml 5.3.1 reachable"]}
    arts[5] = zipped({"change-intel-deps/dependencies.json": json.dumps(report).encode()})
    check = ["--check", "change-intel-deps=change-intel-deps/dependencies.json"]
    assert run(tmp_path, FakeGitLab(jobs, arts), *check) == 1                       # review required, none given
    assert run(tmp_path, FakeGitLab(jobs, arts, approvers=("lead",)), *check) == 0
    del arts[5]
    assert run(tmp_path, FakeGitLab(jobs, arts, approvers=("lead",)), *check) == 1  # no report: fail closed


def test_note_is_posted_once_then_updated(tmp_path):
    notes = [{"id": 1, "body": gitlab_client.MARKER + " forged by someone else", "author": {"id": 3}}]
    fake = FakeGitLab(*pipeline(), notes=notes)
    assert run(tmp_path, fake, "--note") == 0
    assert len(notes) == 2 and notes[0]["body"].endswith("someone else")
    shutil.rmtree(tmp_path / "w")
    jobs, arts = pipeline(states={"gitleaks": "failed"})
    fake = FakeGitLab(jobs, arts, notes=notes)
    assert run(tmp_path, fake, "--note") == 1
    assert len(notes) == 2 and "❌ failed" in notes[1]["body"]


def test_note_failure_does_not_change_the_result(tmp_path, capsys):
    class NoNotes(FakeGitLab):
        def __call__(self, req, timeout=None):
            if req.full_url.endswith("/user"):
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", email.message.Message(), None)
            return super().__call__(req, timeout)
    assert run(tmp_path, NoNotes(*pipeline()), "--note") == 0
    assert "note not written" in capsys.readouterr().out


def test_token_is_not_sent_to_another_host(tmp_path):
    fake = FakeGitLab(*pipeline(), redirect_artifacts=True)
    assert run(tmp_path, fake) == 0
    storage = [c for c in fake.calls if "storage.example.net" in c[1]]
    assert storage and all(c[2] is None for c in storage)
    assert all(c[2] == "glpat-test" for c in fake.calls if "gitlab.example.com" in c[1])


def test_token_is_not_sent_after_a_downgrade_to_http():
    """Same host, but https -> http: the token would travel in clear, so it is left off."""
    seen = []

    def opener(req, timeout=None):
        seen.append((req.full_url, req.get_header("Private-token")))
        if req.full_url.startswith("https://"):
            hdrs = email.message.Message()
            hdrs["Location"] = "http://gitlab.example.com/api/v4/x"
            raise urllib.error.HTTPError(req.full_url, 302, "Found", hdrs, None)
        return Resp(b"{}")

    gitlab_client.Api(API, "glpat-test", opener).request("GET", "x")
    assert seen == [(f"{API}/x", "glpat-test"), ("http://gitlab.example.com/api/v4/x", None)]


def test_the_example_writes_no_note_by_default_and_the_note_says_it_is_not_the_gate():
    """The token is readable by the merge request's own jobs; with `api` scope a note could be rewritten. The example
    leaves --note out, and the note itself says only the gate job counts."""
    import re
    yaml = pytest.importorskip("yaml")
    text = WORKFLOW.read_text(encoding="utf-8")
    script = "\n".join(yaml.safe_load(text)["change-intel-gate"]["script"])
    commands = "\n".join(ln for ln in script.splitlines() if not ln.strip().startswith("#"))
    assert "gitlab_client.py gate" in commands and not re.search(r"(^|\s)--note(\s|$)", commands)
    assert "The token:" in text and "read_api" in text
    body = gitlab_client.note_body("decision", "gate", True)
    assert "information only" in body and "`change-intel-gate` job's result is what counts" in body


def test_without_a_token_the_gate_fails(tmp_path, capsys):
    env = {k: v for k, v in ENV.items() if k != "CHANGE_INTEL_GITLAB_TOKEN"}
    assert run(tmp_path, FakeGitLab(*pipeline()), env=env) == 2
    assert "CHANGE_INTEL_GITLAB_TOKEN" in capsys.readouterr().out


def test_gitlab_unreachable_fails(tmp_path):
    def down(req, timeout=None):
        raise urllib.error.URLError("connection refused")
    assert run(tmp_path, down) == 2


def test_latest_attempt_of_a_job_counts():
    jobs = gitlab_client.latest_jobs([job(2, "a", "failed"), job(8, "a", "success"), job(5, "a", "failed")])
    assert jobs["a"]["id"] == 8


def test_fence_cannot_be_closed_from_inside():
    text = "row ``` [x](https://evil) @all\n````"
    out = gitlab_client.fence(text)
    fence = out.split("text", 1)[0]
    assert len(fence) == 5 and out.rstrip().endswith(fence) and out.count(fence) == 2


def test_member_never_extracts_other_paths():
    z = zipped({"../evil.sarif": b"x", "a/b.sarif": b"y"})
    assert gitlab_client.member(z, "b.sarif") is None
    assert gitlab_client.member(z, "a/b.sarif") == b"y"
    assert gitlab_client.member(b"not a zip", "a") is None


# ------------------------------------------------------------------------------------------------- example file

def test_example_pipeline_is_wired():
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    decide, gate = doc["change-intel-decide"], doc["change-intel-gate"]
    assert decide["stage"] == ".pre" and gate["stage"] == ".post"
    assert gate["rules"][0]["when"] == "always"
    assert doc[".change-intel"]["image"]["name"] == "$CHANGE_INTEL_IMAGE"
    assert "@sha256:" in doc["variables"]["CHANGE_INTEL_IMAGE"]
    gate_script = "\n".join(gate["script"])
    assert "gitlab_client.py gate" in gate_script and "--decide-job change-intel-decide" in gate_script
    assert 'FETCH_HEAD:.change-intel/catalogue.toml' in gate_script        # policy from the target branch
    decide_script = "\n".join(decide["script"])
    assert "decide.py" in decide_script and "changes.diff" in decide_script
    assert "change-intel-decision/" in decide["artifacts"]["paths"]
    assert "--jobs-trigger security-jobs" in gate_script and "--advisory" not in decide_script + gate_script
    trigger = doc["security-jobs"]
    assert trigger["trigger"] == {"include": [{"artifact": "change-intel-decision/security-jobs.yml",
                                               "job": "change-intel-decide"}], "strategy": "depend"}
    assert decide_script.index("gitlab_client.py\" child") < decide_script.index("assess") < decide_script.index("shadow.py") \
        < decide_script.index("decide.py") < decide_script.rindex("gitlab_client.py\" child")
    for name in ("security-jobs", "change-intel-deps", "change-intel-decide"):
        assert doc[name]["allow_failure"] is True, name
    doc = yaml.safe_load((WORKFLOW.parent / "security-jobs-example.yml").read_text(encoding="utf-8"))
    for name in ("gitleaks", "bandit", "unit-tests"):
        assert doc[name]["allow_failure"] is True and "rules" not in doc[name], name
    assert "allow_failure" not in gate
    for name, f in (("gitleaks", "gitleaks.sarif"), ("bandit", "bandit.sarif")):
        assert doc[name]["artifacts"] == {"when": "always", "paths": [f]}


@pytest.mark.parametrize("mode, approvers, code", [("advise", (), 0), ("require_signoff", (), 1),
                                                   ("require_signoff", ("lead",), 0)])
def test_pentest_signoff_on_gitlab(tmp_path, mode, approvers, code):
    """Plan step 17.4: on GitLab a `required` manual pentest under require_signoff needs a merge request approval;
    advise changes nothing."""
    jobs, arts = pipeline()
    a = json.loads((FIXTURES / "none.json").read_text(encoding="utf-8"))
    a["manual_pentest"] = {"level": "required", "reasons": [{"rule": "authz-logic", "level": "required", "why": "w"}],
                           "hotspots": []}
    arts[1] = zipped({"change-intel-decision/assessment.json": json.dumps(a).encode(),
                      "change-intel-decision/changes.diff": b""})
    cat = tmp_path / "catalogue.toml"
    cat.write_text(CATALOGUE.replace('baseline = ["gitleaks"]', f'baseline = ["gitleaks"]\npentest = "{mode}"'),
                   encoding="utf-8")
    fake = FakeGitLab(jobs, arts, author="dev", approvers=approvers)
    argv = ["gate", "--catalogue", str(cat), "--work", str(tmp_path / "w")]
    assert gitlab_client.main(argv, env=dict(ENV), opener=fake) == code


# ------------------------------------------------------------------------------- job choice: the child pipeline (14.4)

def child_run(tmp_path, child_names, *, bandit=0, answer=None, bridge=None, fixture="high.json", catalogue=CATALOGUE, approvers=("lead",)):
    """The gate with --jobs-trigger: change-intel's jobs in pipeline 7, the client's in its child pipeline 8."""
    states = child_names if isinstance(child_names, dict) else dict.fromkeys(child_names, "success")
    fake = FakeGitLab([job(1, "change-intel-decide"), job(9, "change-intel-gate", "running", artifacts=False)],
                      {}, approvers=approvers)
    ids = {"gitleaks": 12, "bandit": 13, "unit-tests": 14}
    fake.child = [job(ids[n], n, s, artifacts=n != "unit-tests") for n, s in states.items()]
    fake.bridges = [{"id": 5, "name": "security-jobs", "status": "success",
                     "downstream_pipeline": {"id": 8, "project_id": 42}}] if bridge is None else bridge
    files = {"change-intel-decision/assessment.json": (FIXTURES / fixture).read_bytes(), "change-intel-decision/changes.diff": b""}
    if answer:
        files["change-intel-decision/shadow.json"] = json.dumps({"schema": 1, "jobs": {"bandit": {
            "would": answer, "reasons": ["r"], "tool": "bandit", "version": "1"}}}).encode()
    fake.artifacts = {1: zipped(files), 12: zipped({"gitleaks.sarif": sarif(0)}), 13: zipped({"bandit.sarif": sarif(bandit)})}
    cat = tmp_path / "catalogue.toml"
    cat.write_text(catalogue, encoding="utf-8")
    return gitlab_client.main(["gate", "--catalogue", str(cat), "--work", str(tmp_path / "w"), "--jobs-trigger", "security-jobs"],
                              env=dict(ENV), opener=fake)


ALL = ("gitleaks", "bandit", "unit-tests")


def test_child_pipeline_chosen_jobs_pass(tmp_path):
    assert child_run(tmp_path, ALL) == 0


@pytest.mark.parametrize("missing", ALL)
def test_child_pipeline_a_chosen_job_that_did_not_run_fails(tmp_path, missing):
    assert child_run(tmp_path, [n for n in ALL if n != missing]) == 1


def test_child_pipeline_a_job_that_could_not_report_anything_may_be_left_out(tmp_path):
    assert child_run(tmp_path, ("gitleaks", "unit-tests"), answer="skip") == 0
    assert child_run(tmp_path, ("gitleaks", "unit-tests"), answer="run") == 1


def test_child_pipeline_failed_job_fails(tmp_path):
    assert child_run(tmp_path, {"gitleaks": "success", "bandit": "success", "unit-tests": "failed"}) == 1


@pytest.mark.parametrize("bridge", [[], [{"id": 5, "name": "security-jobs", "status": "failed", "downstream_pipeline": None}],
                                    [{"id": 5, "name": "other", "downstream_pipeline": {"id": 8, "project_id": 42}}],
                                    [{"id": 5, "name": "security-jobs", "downstream_pipeline": {"id": 8, "project_id": 43}}]])
def test_without_our_own_child_pipeline_the_gate_fails(tmp_path, bridge, capsys):
    assert child_run(tmp_path, ALL, bridge=bridge) == 1


def test_a_client_job_in_the_parent_pipeline_does_not_count(tmp_path):
    fake = FakeGitLab(*pipeline())
    fake.bridges = [{"id": 5, "name": "security-jobs", "downstream_pipeline": {"id": 8, "project_id": 42}}]
    assert run(tmp_path, fake, "--jobs-trigger", "security-jobs") == 1


def child_yaml(tmp_path, decision, catalogue=CATALOGUE):
    yaml = pytest.importorskip("yaml")
    cat, dec, out = tmp_path / "c.toml", tmp_path / "decision.json", tmp_path / "child.yml"
    cat.write_text(catalogue, encoding="utf-8")
    if decision is not None:
        dec.write_text(decision if isinstance(decision, str) else json.dumps(decision), encoding="utf-8")
    assert gitlab_client.main(["child", "--catalogue", str(cat), "--decision", str(dec), "--jobs-file", ".gitlab/j.yml",
                               "--out", str(out)], env={}) == 0
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc.pop("include") == [{"local": "/.gitlab/j.yml"}] and doc.pop("workflow") == {"rules": [{"when": "always"}]}
    return doc


def test_child_yaml_turns_off_only_what_a_sound_decision_leaves_out(tmp_path):
    off = {"rules": [{"when": "never"}]}
    good = {"mode": "enforce", "problems": [], "run": ["gitleaks", "tests"]}
    assert child_yaml(tmp_path, good) == {"bandit": off}
    assert child_yaml(tmp_path, good | {"run": []}) == {"bandit": off, "unit-tests": off}       # never the baseline


@pytest.mark.parametrize("decision", [None, "{", [], {"run": "gitleaks", "mode": "enforce"},
                                      {"run": ["gitleaks"], "mode": "advisory", "problems": []},
                                      {"run": ["gitleaks"], "mode": "enforce", "problems": ["x"]}])
def test_child_yaml_without_a_sound_decision_runs_every_job(tmp_path, decision):
    assert child_yaml(tmp_path, decision) == {}


@pytest.mark.parametrize("approved, pushes, code", [
    ("2026-12-28T06:00:12.413Z", ["2026-12-28T05:59:46.180Z"], 0),
    ("2026-12-28T06:00:12.413Z", ["2026-12-28T06:05:00.000Z", "2026-12-28T05:59:46.180Z"], 1),      # a commit after the approval
    ("2026-12-28T08:00:12.413+02:00", ["2026-12-28T06:05:00.000Z"], 1),                               # the same moment, another offset
    (None, ["2026-12-28T06:05:00.000Z"], 0)])                                                         # an older GitLab gives no time
def test_an_approval_before_the_last_push_does_not_count(tmp_path, approved, pushes, code):
    fake = FakeGitLab(*pipeline("high.json"), approvers=("lead",))
    fake.approved_at, fake.pushes = approved, pushes
    assert run(tmp_path, fake) == code


def test_the_dependency_check_gets_a_commit_id():
    """run_deps.py compares it with the checkout; on a real GitLab the literal HEAD made every check incomplete."""
    text = WORKFLOW.read_text(encoding="utf-8")
    deps = text[text.index("run_deps.py"):].split("--out-dir")[0]
    assert '--head "$(git rev-parse HEAD)"' in deps
