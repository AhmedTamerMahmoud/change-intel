"""ci/shadow.py (plan step 22.4): the job selection trial says what a contract would skip and changes nothing."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
import tomllib
from pathlib import Path

import pytest
import yaml
from conftest import CI_DIR, load_fixture

import client_catalogue
import client_comment
import client_gate
import decide
import shadow

CATALOGUE = """
schema = 1
[settings]
baseline = ["tests"]
findings = "new"
contracts = "show"
[jobs.tests]
format = "exit"
[jobs.bandit]
profile = "bandit"
results = "bandit.sarif"
triggers = []
min_risk = "none"
categories = ["authentication", "authorization", "input_handling", "crypto_secrets"]
[jobs.osv]
profile = "osv-scanner"
results = "osv.sarif"
"""
OLD = "import os\n\n\ndef f(a):\n    return a\n"
SAFE = OLD + "\n\ndef g(a):\n    return a + 1\n"
EVAL = OLD + "\n\ndef g(a):\n    return eval(a)\n"


def cat():
    return client_catalogue.parse(tomllib.loads(CATALOGUE))


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
                           "-c", "core.autocrlf=false", *args], check=True, capture_output=True, text=True).stdout.strip()


def repo_with(tmp_path: Path, new: dict[str, bytes | None]) -> str:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "app.py").write_bytes(OLD.encode())
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    for name, data in new.items():
        if data is None:
            (repo / name).unlink()
        else:
            (repo / name).write_bytes(data)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "head")
    return str(repo)


def ask(tmp_path, new, **kw):
    return shadow.shadow(cat(), repo_with(tmp_path, new), "HEAD^", "HEAD", **kw)["jobs"]


def test_only_jobs_with_a_contract_get_an_answer(tmp_path):
    jobs = ask(tmp_path, {"app.py": SAFE.encode()})
    assert list(jobs) == ["bandit"] and jobs["bandit"]["would"] == "skip" and jobs["bandit"]["version"] == "1.9.4"
    assert jobs["bandit"]["reasons"]


@pytest.mark.parametrize("new", [{"app.py": EVAL.encode()}, {"app.py": b"def (:\n"}, {"new.py": EVAL.encode()},
                                 {"big.py": b"x = 1\n" * 200_000}, {"d\u00e9 j.py": EVAL.encode()}])
def test_a_risky_unparsable_or_too_large_file_runs_the_job(tmp_path, new):
    assert ask(tmp_path, new)["bandit"]["would"] == "run"


def test_a_deleted_file_is_read(tmp_path):
    assert ask(tmp_path, {"app.py": None})["bandit"]["would"] in ("run", "skip")


@pytest.mark.parametrize("base", ["0" * 40, "HEAD"])      # unknown, and the same commit twice
def test_wrong_commits_run_the_job(tmp_path, base):
    repo = repo_with(tmp_path, {"app.py": SAFE.encode()})
    a = shadow.shadow(cat(), repo, base, "HEAD")["jobs"]["bandit"]
    assert a["would"] == "run" and "could not be read" in a["reasons"][0]


def test_a_slow_check_is_stopped_and_runs_the_job(tmp_path):
    folder = tmp_path / "contracts"
    folder.mkdir()
    c = json.loads((CI_DIR.parent / "policy" / "contracts" / "bandit.json").read_text(encoding="utf-8"))
    c["rules"] = {k: {**v, "at": ["re", "(a+)+$"], "if": True} if isinstance(v, dict) else v for k, v in c["rules"].items()} \
        if isinstance(c["rules"], dict) else [{**r, "at": ["re", "(a+)+$"], "if": True} for r in c["rules"]]
    (folder / "bandit.json").write_text(json.dumps(c), encoding="utf-8")
    start = time.monotonic()
    a = ask(tmp_path, {"app.py": (OLD + "x = '" + "a" * 60 + "!'\n").encode()}, limit=3, folder=str(folder))["bandit"]
    assert a["would"] == "run" and "longer than 3 s" in a["reasons"][0]
    assert time.monotonic() - start < 20


def write(tmp_path: Path, would: str, findings: int = 0) -> tuple[Path, dict, dict]:
    """Artifacts of a run: Bandit chosen, with `findings` new findings; `needs` as GitHub gives it."""
    a = load_fixture("high.json")
    d = tmp_path / "change-intel-decision"
    d.mkdir()
    (d / "assessment.json").write_text(json.dumps(a), encoding="utf-8")
    (d / "changes.diff").write_text("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -0,0 +1 @@\n+eval(x)\n",
                                    encoding="utf-8")
    (d / "shadow.json").write_text(json.dumps({"schema": 1, "jobs": {"bandit": {
        "would": would, "reasons": ["no rule | <b>@team</b>"], "tool": "bandit", "version": "1.9.4"}}}), encoding="utf-8")
    needs = {"decide": {"result": "success", "outputs": {"handover": " ".join(
        f"{f.name}={hashlib.sha256(f.read_bytes()).hexdigest()}" for f in d.iterdir())}},
        "human-review": {"result": "success"}, "gate": {"result": "success"}, "tests": {"result": "success"}}
    for job, n in (("bandit", findings), ("osv", 0)):
        r = tmp_path / f"change-intel-result-{job}" / f"{job}.sarif"
        r.parent.mkdir()
        r.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": job}}, "results": [
            {"ruleId": "B307", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}] * n}]}), encoding="utf-8")
        needs[job] = {"result": "success", "outputs": {"result-sha256": hashlib.sha256(r.read_bytes()).hexdigest()}}
    return d, needs, a


def comment(tmp_path, d, needs) -> str:
    c = tmp_path / "catalogue.toml"
    c.write_text(CATALOGUE, encoding="utf-8")
    out = tmp_path / "comment.md"
    assert client_comment.main(["--catalogue", str(c), "--assessment", str(d / "assessment.json"), "--needs-json",
                                json.dumps(needs), "--results", str(tmp_path), "--diff", str(d / "changes.diff"),
                                "--require-fingerprints", "--out", str(out)]) == 0
    return out.read_text(encoding="utf-8")


def test_a_finding_of_a_would_skip_job_is_a_miss_in_the_comment(tmp_path):
    d, needs, _ = write(tmp_path, "skip", 1)
    text = comment(tmp_path, d, needs)
    assert "**Job selection trial**" in text and "that it was expected not to be able to find" in text and "would skip" in text and "1 new: a miss" in text
    assert "<b>" not in text and "@team" not in text


def test_a_right_skip_and_a_pending_run(tmp_path):
    d, needs, _ = write(tmp_path, "skip")
    assert "nothing new" in comment(tmp_path, d, needs)
    del needs["gate"]
    text = comment(tmp_path, d, needs)
    assert "would skip" in text and "miss" not in text.split("**Job selection trial**")[1].split("<details>")[0]


def test_a_replaced_or_odd_answer_is_not_shown(tmp_path):
    d, needs, _ = write(tmp_path, "run", 1)
    s = d / "shadow.json"
    s.write_text(s.read_text(encoding="utf-8").replace('"run"', '"skip"'), encoding="utf-8")
    assert "Job selection trial" not in comment(tmp_path, d, needs)
    s.write_text("[]", encoding="utf-8")
    assert shadow.read(d / "assessment.json") == {}


def test_the_decision_and_the_gate_are_the_same_with_and_without_the_trial(tmp_path):
    d, needs, a = write(tmp_path, "skip", 1)
    c = tmp_path / "catalogue.toml"
    c.write_text(CATALOGUE, encoding="utf-8")

    def run():
        out, gh = tmp_path / "decision.json", tmp_path / "gh"
        gh.write_text("")
        code = decide.main(["--catalogue", str(c), "--assessment", str(d / "assessment.json"), "--out", str(out),
                            "--github-output", str(gh)])
        gate = client_gate.main(["--catalogue", str(c), "--assessment", str(d / "assessment.json"), "--results",
                                 str(tmp_path), "--diff", str(d / "changes.diff"), "--require-fingerprints",
                                 "--needs-json", json.dumps(needs)])
        return code, gate, gh.read_text(), json.loads(out.read_text(encoding="utf-8"))
    with_trial = run()
    (d / "shadow.json").unlink()
    without = run()
    assert with_trial[:3] == without[:3]
    chosen = with_trial[3].pop("shadow")
    assert without[3].pop("shadow") == {} and with_trial[3] == without[3]
    assert set(chosen) == {"bandit"} and "bandit" in with_trial[3]["run"]


SKIP = CATALOGUE.replace('"show"', '"choose"', 1)
DEFAULT = CATALOGUE.replace('contracts = "show"\n', "", 1)


def both(tmp_path, d, needs, catalogue: str) -> tuple[dict, int]:
    c, out = tmp_path / "catalogue.toml", tmp_path / "decision.json"
    c.write_text(catalogue, encoding="utf-8")
    decide.main(["--catalogue", str(c), "--assessment", str(d / "assessment.json"), "--out", str(out)])
    gate = client_gate.main(["--catalogue", str(c), "--assessment", str(d / "assessment.json"), "--results", str(tmp_path),
                             "--diff", str(d / "changes.diff"), "--require-fingerprints", "--needs-json", json.dumps(needs)])
    return json.loads(out.read_text(encoding="utf-8")), gate


@pytest.mark.parametrize("catalogue", [SKIP, DEFAULT])
def test_contracts_choose_leaves_the_job_out_and_the_gate_accepts_it(tmp_path, catalogue):
    d, needs, _ = write(tmp_path, "skip")
    needs["bandit"] = {"result": "skipped"}
    dec, gate = both(tmp_path, d, needs, catalogue)
    assert "bandit" not in dec["run"] and "tests" in dec["run"] and dec["skipped"]["bandit"] and gate == 0
    assert both(tmp_path, d, needs, CATALOGUE)[1] == 1              # "show": the gate still wants the job


@pytest.mark.parametrize("damage", ["replaced", "missing", "no fingerprint", "decide says run"])
def test_a_skip_the_gate_cannot_confirm_fails(tmp_path, damage):
    d, needs, _ = write(tmp_path, "run" if damage in ("replaced", "decide says run") else "skip")
    needs["bandit"] = {"result": "skipped"}
    s = d / "shadow.json"
    if damage == "replaced":
        s.write_text(s.read_text(encoding="utf-8").replace('"run"', '"skip"'), encoding="utf-8")
    elif damage == "missing":
        s.unlink()
    elif damage == "no fingerprint":
        o = needs["decide"]["outputs"]
        o["handover"] = " ".join(t for t in o["handover"].split() if not t.startswith("shadow.json"))
    assert both(tmp_path, d, needs, SKIP)[1] == 1


@pytest.mark.parametrize("change", [
    ('baseline = ["tests"]', 'baseline = ["tests", "bandit"]'),                       # never a baseline job
    ('findings = "new"\n', 'findings = "all"\n'),                                     # old findings count too
    ('contracts = "choose"', 'contracts = "choose"\nselection = "advisory"')])           # every job runs
def test_what_contracts_may_never_skip(tmp_path, change):
    d, needs, _ = write(tmp_path, "skip")
    dec, _gate = both(tmp_path, d, needs, SKIP.replace(*change, 1))
    assert "bandit" in dec["run"] and not dec["skipped"]


def test_a_chosen_job_says_what_in_the_change_it_is_for(tmp_path):
    d, needs, _ = write(tmp_path, "run")
    dec, _gate = both(tmp_path, d, needs, SKIP)
    assert "no rule" in dec["would_run"]["bandit"] and "bandit" in dec["run"]


def test_problems_run_every_job_whatever_the_contract_says(tmp_path):
    d, needs, _ = write(tmp_path, "skip")
    (d / "assessment.json").write_text("{", encoding="utf-8")
    dec, gate = both(tmp_path, d, needs, SKIP)
    assert set(dec["run"]) == {"tests", "bandit", "osv"} and not dec["skipped"] and gate == 1


def test_an_unknown_contracts_setting_is_an_error():
    c = client_catalogue.parse(tomllib.loads(SKIP.replace('"choose"', '"always"')))
    assert c.contracts == "show" and any("contracts" in e for e in c.errors)


def test_the_comment_names_the_skipped_job(tmp_path):
    d, needs, a = write(tmp_path, "skip")
    needs["bandit"] = {"result": "skipped"}
    c = client_catalogue.parse(tomllib.loads(SKIP))
    text = client_comment.render(c, a, [], needs, shadow_answers=shadow.read(d / "assessment.json"))
    assert "cannot make it report anything new" in text and "@team" not in text


def test_the_example_workflow_runs_the_trial_before_decide_and_cannot_fail_on_it():
    wf = yaml.safe_load((CI_DIR / "github" / "client-pipeline-example.yml").read_text(encoding="utf-8"))
    steps = wf["jobs"]["decide"]["steps"]
    names = [s.get("name", "") for s in steps]
    i = next(k for k, n in enumerate(names) if n.startswith("What each job could find"))
    assert names[i + 1] == "Decide" and steps[i]["continue-on-error"] is True
    assert "OPENROUTER" not in json.dumps(steps[i]) and "--network none" in steps[i]["run"]
    assert "shadow.json" in next(s for s in steps if s.get("id") == "fingerprint")["run"]
    gate = json.dumps(wf["jobs"]["gate"])
    assert "shadow" not in gate


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_the_command_line_writes_the_file_next_to_the_assessment(tmp_path):
    repo = repo_with(tmp_path, {"app.py": SAFE.encode()})
    c = tmp_path / "catalogue.toml"
    c.write_text(CATALOGUE, encoding="utf-8")
    out = tmp_path / shadow.NAME
    assert shadow.main(["--catalogue", str(c), "--repo", repo, "--base", "HEAD^", "--out", str(out)]) == 0
    assert shadow.read(tmp_path / "assessment.json")["bandit"]["would"] == "skip"
