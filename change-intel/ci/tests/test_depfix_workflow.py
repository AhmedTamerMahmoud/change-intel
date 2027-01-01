"""ci/github/change-intel-depfix.yml (nightly fixes) + ci/run_depfix.py + ci/propose_fix.py."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

import propose_fix
import run_depfix
from conftest import CI_DIR

yaml = pytest.importorskip("yaml")
WF_FILE = CI_DIR / "github" / "change-intel-depfix.yml"
CALLER_FILE = CI_DIR / "github" / "example-depfix-caller.yml"


def load(p: Path) -> dict:
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if True in data:
        data["on"] = data.pop(True)
    return data


WF = load(WF_FILE)
JOBS = WF["jobs"]


# --------------------------------------------------------------------------- workflow hardening

def test_jobs_and_least_privilege():
    assert set(JOBS) == {"plan", "fix", "propose"} and WF["permissions"] == {}
    assert JOBS["plan"]["permissions"] == {"contents": "read"}
    assert JOBS["fix"]["permissions"] == {"contents": "read"}
    assert JOBS["propose"]["permissions"] == {"contents": "write", "pull-requests": "write"}


def test_the_writing_job_runs_no_project_code():
    steps = JOBS["propose"]["steps"]
    assert not any("setup-uv" in s.get("uses", "") for s in steps)
    runs = [s["run"] for s in steps if "run" in s]
    assert runs == ['python3 "$ENGINE_DIR/ci/propose_fix.py" --results fixes --repo target --base-branch "$BASE_BRANCH"']


def test_model_keys_reach_only_the_fix_step():
    for secret in ("anthropic-api-key", "openrouter-api-key"):
        holders = [(n, s.get("name")) for n, j in JOBS.items() for s in j["steps"] if secret in str(s.get("env", {}))]
        assert holders == [("fix", "change-intel depfix / mitigate")], secret
    assert "pr-token" in str(JOBS["propose"]["steps"][-1]["env"])


def test_pinned_actions_no_expressions_in_scripts_no_persisted_credentials():
    text = WF_FILE.read_text(encoding="utf-8")
    for ref, comment in re.findall(r"uses:\s*(\S+)(.*)", text):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"# v\d+\.\d+\.\d+", comment), ref
    for job in JOBS.values():
        for s in job["steps"]:
            assert "${{" not in s.get("run", ""), s.get("name")
            if "actions/checkout@" in s.get("uses", ""):
                assert s["with"]["persist-credentials"] is False


def test_caller_runs_on_a_schedule_only():
    call = load(CALLER_FILE)
    assert set(call["on"]) == {"schedule", "workflow_dispatch"} and call["permissions"] == {}
    assert call["jobs"]["depfix"]["secrets"] != "inherit"
    text = re.sub(r"#.*", "", CALLER_FILE.read_text(encoding="utf-8") + WF_FILE.read_text(encoding="utf-8"))
    assert "pull_request_target" not in text and "workflow_run" not in text


# --------------------------------------------------------------------------- run_depfix.py

def pkg(name, verdict, dev=False, eco="pypi"):
    return {"package": name, "ecosystem": eco, "verdict": verdict, "dev": dev, "version": "1"}


def test_plan_picks_reachable_runtime_first_and_caps():
    report = {"status": "ok", "packages": [pkg("zz", "unknown"), pkg("devtool", "reachable", dev=True),
                                           pkg("yaml-x", "reachable"), pkg("safe", "not_imported"),
                                           pkg("bad name;rm", "reachable"), pkg("@scope/pkg", "reachable", eco="npm")]}
    got = [p["package"] for p in run_depfix.plan(report, 10)]
    assert got == ["@scope/pkg", "yaml-x", "devtool", "zz"]
    assert run_depfix.plan(report, 2) == run_depfix.plan(report, 10)[:2]
    assert run_depfix.plan(report, 10)[0]["slug"] == "scope-pkg"


def test_plan_with_no_usable_report(tmp_path):
    gh = tmp_path / "gh"
    assert run_depfix.main(["plan", "--report", str(tmp_path / "missing.json"), "--github-output", str(gh)]) == 0
    assert 'has_work=false' in gh.read_text() and '"include": []' in gh.read_text()


FAKE = r'''
import json, sys, pathlib
args = sys.argv[1:]
cmd = args[0]
out = pathlib.Path(args[args.index("--out-dir") + 1]); out.mkdir(parents=True, exist_ok=True)
plan = json.loads({plan!r})
open(str(out) + ".args", "w").write(json.dumps(args))
if cmd == "depfix":
    st = plan["depfix"]
    json.dump({{"status": st, "current": "1.0", "version": "2.0", "branch": "change-intel/depfix/lib-2.0"}},
              open(out / "depfix.json", "w"))
    if st == "verified":
        (out / "depfix.patch").write_text("diff --git a/requirements.txt b/requirements.txt\n")
        (out / "PR.md").write_text("upgrade")
else:
    st = plan["mitigate"]
    json.dump({{"status": st, "version": "1.0", "branch": "change-intel/mitigate/lib"}}, open(out / "mitigate.json", "w"))
    if st in ("mitigated", "guarded"):
        (out / "mitigate.patch").write_text("diff --git a/app.py b/app.py\n")
        (out / "PR.md").write_text("mitigation")
'''


def run_fix(tmp_path, plan, *extra):
    script = tmp_path / "engine.py"
    script.write_text(FAKE.format(plan=json.dumps(plan)), encoding="utf-8")
    out = tmp_path / "fix"
    rc = run_depfix.main(["fix", "--repo", str(tmp_path), "--package", "lib", "--ecosystem", "pypi",
                          "--test-command", "pytest -q", "--install-command", "pip install -r requirements.txt",
                          "--engine-cmd", f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}",
                          "--out-dir", str(out), *extra])
    return rc, json.loads((out / "result.json").read_text(encoding="utf-8")), out


def test_fix_prefers_a_verified_upgrade(tmp_path):
    rc, r, out = run_fix(tmp_path, {"depfix": "verified", "mitigate": "mitigated"}, "--verdict", "reachable",
                         "--mitigate", "--model", "x")
    assert rc == 0 and r["kind"] == "depfix" and r["patch"] == "depfix/depfix.patch"
    assert not (out / "mitigate").exists()                         # no mitigation when the upgrade works
    args = json.loads((out / "depfix.args").read_text())
    assert ["--stage", "install=pip install -r requirements.txt"] == args[args.index("--stage"):][:2]
    assert "test=pytest -q" in args


def test_fix_falls_back_to_mitigation_only_when_reachable_with_a_model(tmp_path):
    plan = {"depfix": "failed", "mitigate": "mitigated"}
    (tmp_path / "a").mkdir()
    _, r, _ = run_fix(tmp_path / "a", plan, "--verdict", "reachable", "--mitigate", "--model", "openrouter:z-ai/glm-4.7")
    assert r["kind"] == "mitigate" and r["title"].startswith("Mitigation (not a fix)")
    (tmp_path / "b").mkdir()
    _, r, _ = run_fix(tmp_path / "b", plan, "--verdict", "unknown", "--mitigate", "--model", "x")
    assert r["kind"] == "none" and r["status"] == "no_fix"         # unknown: no call site to patch
    (tmp_path / "c").mkdir()
    _, r, _ = run_fix(tmp_path / "c", plan, "--verdict", "reachable", "--mitigate")
    assert r["kind"] == "none" and "needs a model" in r["notes"][0]


def test_fix_auto_model_picks_by_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    run_fix(tmp_path, {"depfix": "verified", "mitigate": "failed"}, "--model", "auto")
    assert "model: openrouter:google/gemma-4-31b-it" in capsys.readouterr().out
    assert run_depfix.main(["fix", "--repo", ".", "--package", "x;rm -rf", "--ecosystem", "pypi",
                            "--test-command", "t", "--out-dir", str(tmp_path / "o")]) == 2


def test_fix_auto_model_takes_the_first_of_a_pair(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    run_fix(tmp_path, {"depfix": "verified", "mitigate": "failed"}, "--model", "auto",
            "--openrouter-model", "google/gemma-4-31b-it+qwen/qwen3.8-27b+qwen/qwen4-35b-a3b")
    out = capsys.readouterr().out
    assert "model: openrouter:google/gemma-4-31b-it\n" in out and "qwen" not in out


# --------------------------------------------------------------------------- propose_fix.py

ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@t"}
UPGRADE = ("diff --git a/requirements.txt b/requirements.txt\n--- a/requirements.txt\n+++ b/requirements.txt\n"
           "@@ -1 +1 @@\n-lib==1.0\n+lib==2.0\n")


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    # like a CI checkout on Linux: no line-ending conversion (a Windows machine's global autocrlf would add CRLF)
    for args in (["init", "-q", "-b", "main"], ["config", "core.autocrlf", "false"]):
        subprocess.run(["git", "-C", str(r), *args], check=True, env=ENV)
    (r / "requirements.txt").write_text("lib==1.0\n")
    (r / "tests").mkdir()
    (r / "tests" / "test_app.py").write_text("def test_x():\n    assert True\n")
    subprocess.run(["git", "-C", str(r), "add", "-A"], check=True, env=ENV)
    subprocess.run(["git", "-C", str(r), "commit", "-qm", "base"], check=True, env=ENV)
    return r


def result(tmp_path, patch, branch="change-intel/depfix/lib-2.0", kind="depfix"):
    d = tmp_path / "fixes" / f"change-intel-fix-{kind}"
    (d / kind).mkdir(parents=True)
    (d / kind / f"{kind}.patch").write_text(patch, encoding="utf-8")
    (d / kind / "PR.md").write_text("body", encoding="utf-8")
    (d / "result.json").write_text(json.dumps({"package": "lib", "kind": kind, "status": "verified", "branch": branch,
                                               "title": "Upgrade lib", "body": f"{kind}/PR.md",
                                               "patch": f"{kind}/{kind}.patch"}), encoding="utf-8")
    return tmp_path / "fixes"


def test_check_patch_rules():
    assert propose_fix.check_patch(UPGRADE, 400) == []
    edit_test = ("diff --git a/tests/test_app.py b/tests/test_app.py\n--- a/tests/test_app.py\n+++ b/tests/test_app.py\n"
                 "@@ -1 +1 @@\n-x\n+y\n")
    ci = "diff --git a/.github/workflows/x.yml b/.github/workflows/x.yml\n@@ -1 +1 @@\n-a\n+b\n"
    delete = "diff --git a/app.py b/app.py\ndeleted file mode 100644\n--- a/app.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
    new_test = ("diff --git a/tests/test_new.py b/tests/test_new.py\nnew file mode 100644\n--- /dev/null\n"
                "+++ b/tests/test_new.py\n@@ -0,0 +1 @@\n+def test_new(): pass\n")
    assert any("existing tests" in b for b in propose_fix.check_patch(edit_test, 400))
    assert any("CI files" in b for b in propose_fix.check_patch(ci, 400))
    assert any("delete" in b for b in propose_fix.check_patch(delete, 400))
    assert propose_fix.check_patch(new_test, 400) == []                 # a new test is fine
    assert any("limit" in b for b in propose_fix.check_patch(UPGRADE, 1))
    assert propose_fix.check_patch("not a diff", 400) == ["the patch changes no file"]


def test_dry_run_applies_and_commits_on_a_fix_branch(tmp_path, repo, capsys):
    rc = propose_fix.main(["--results", str(result(tmp_path, UPGRADE)), "--repo", str(repo), "--base-branch", "main",
                           "--dry-run"])
    assert rc == 0 and "| lib | depfix | committed |" in capsys.readouterr().out
    show = subprocess.run(["git", "-C", str(repo), "show", "change-intel/depfix/lib-2.0:requirements.txt"],
                          capture_output=True, text=True).stdout
    assert show == "lib==2.0\n"
    log = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%an %s", "change-intel/depfix/lib-2.0"],
                         capture_output=True, text=True).stdout.strip()
    assert log == "change-intel Upgrade lib"


@pytest.mark.parametrize("branch", ["main", "change-intel/depfix/../../main", "feature/x", ""])
def test_refuses_unexpected_branch_names(tmp_path, repo, capsys, branch):
    propose_fix.main(["--results", str(result(tmp_path, UPGRADE, branch=branch)), "--repo", str(repo),
                      "--base-branch", "main", "--dry-run"])
    assert "refused" in capsys.readouterr().out


def test_refuses_a_patch_that_edits_tests(tmp_path, repo, capsys):
    bad = ("diff --git a/tests/test_app.py b/tests/test_app.py\n--- a/tests/test_app.py\n+++ b/tests/test_app.py\n"
           "@@ -1,2 +1,2 @@\n def test_x():\n-    assert True\n+    pass\n")
    propose_fix.main(["--results", str(result(tmp_path, bad)), "--repo", str(repo), "--base-branch", "main",
                      "--dry-run"])
    out = capsys.readouterr().out
    assert "refused" in out and "existing tests" in out
    assert subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "-q", "change-intel/depfix/lib-2.0"],
                          capture_output=True).returncode != 0


def test_bad_base_branch_is_an_error(tmp_path, repo):
    assert propose_fix.main(["--results", str(tmp_path), "--repo", str(repo), "--base-branch", "main;id"]) == 2
