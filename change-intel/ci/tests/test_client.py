"""Client integration (decision maker, advisory mode): ci/client_catalogue.py, ci/client_results.py, ci/decide.py,
ci/client_gate.py and the GitHub adapter example ci/github/client-pipeline-example.yml."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from conftest import CI_DIR, FIXTURES, load_fixture

import client_catalogue
import client_gate
import decide
from client_results import count_findings

EXAMPLE = CI_DIR / "client-catalogue.example.toml"
WORKFLOW = CI_DIR / "github" / "client-pipeline-example.yml"


def cat_from(text: str):
    return client_catalogue.parse(tomllib.loads(text))


GOOD = """
schema = 1
[settings]
baseline = ["gitleaks"]
selection = "advisory"
[jobs.gitleaks]
results = "gitleaks.sarif"
[jobs.snyk]
results = "snyk.sarif"
categories = ["dependencies"]
min_risk = "low"
[jobs.zap]
format = "exit"
"""


def sarif(n: int) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}},
                                          "results": [{"ruleId": f"r{i}", "message": {"text": "m"}}
                                                      for i in range(n)]}]}


def put(results: Path, jid: str, name: str, data) -> None:
    d = results / f"change-intel-result-{jid}"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def ok_needs(**over) -> dict:
    needs = {j: {"result": "success"} for j in ("decide", "gitleaks", "snyk", "zap")}
    for k, v in over.items():
        needs[k.replace("_", "-")] = {"result": v}
    return needs


# ------------------------------------------------------------------------------------------------- catalogue

def test_example_catalogue_is_valid():
    cat = client_catalogue.load(EXAMPLE)
    assert cat.errors == []
    assert cat.baseline == ["gitleaks"] and set(cat.jobs) == {"gitleaks", "snyk", "zap"}


def test_good_catalogue_defaults():
    cat = cat_from(GOOD)
    assert cat.errors == []
    assert cat.jobs["gitleaks"].format == "sarif" and cat.jobs["gitleaks"].job == "gitleaks"
    assert cat.jobs["zap"].format == "exit"
    assert cat.fail_on_findings is True and cat.review_risk == "high"


@pytest.mark.parametrize("text, needle", [
    ('schema = 1\n[settings]\nbaseline = []\n[jobs.a]\n', "at least one job"),
    ('schema = 1\n[settings]\nbaseline = ["x"]\n[jobs.a]\n', "has no [jobs.x]"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\nresults = "../a.sarif"\n', "one file name"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\nresults = "sub/a.sarif"\n', "one file name"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\nformat = "junit"\n', "needs a results file"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\nformat = "html"\n', "format must be"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\ncategories = ["magic"]\n', "unknown category"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\nmin_risk = "huge"\n', "unknown min_risk"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\njob = "gate"\n', "reserved"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\njob = "x"\n[jobs.b]\njob = "x"\n', "also used"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\nreview_risk = "none"\n[jobs.a]\n', "review_risk"),
    ('schema = 1\n[settings]\nbaseline = ["a"]\n[jobs.a]\nrun_always = true\n', "unknown field"),
    ('schema = 2\n[settings]\nbaseline = ["a"]\n[jobs.a]\n', "schema must be"),
    ('schema = 1\n[settings]\nbaseline = ["A"]\n[jobs.A]\n', "id must be"),
])
def test_bad_catalogues_are_reported(text, needle):
    errors = cat_from(text).errors
    assert any(needle in e for e in errors), errors


def test_unreadable_catalogue_is_an_error(tmp_path):
    assert client_catalogue.load(tmp_path / "missing.toml").errors
    p = tmp_path / "bad.toml"
    p.write_text("schema = [", encoding="utf-8")
    assert client_catalogue.load(p).errors


def test_cli_validates(tmp_path, capsys):
    assert client_catalogue.main(["--catalogue", str(EXAMPLE)]) == 0
    p = tmp_path / "c.toml"
    p.write_text('schema = 1\n[settings]\nbaseline = ["x"]\n[jobs.a]\n', encoding="utf-8")
    assert client_catalogue.main(["--catalogue", str(p)]) == 1


# ------------------------------------------------------------------------------------------------- results

def test_sarif_counts_only_real_findings(tmp_path):
    data = sarif(2)
    data["runs"][0]["results"] += [
        {"ruleId": "p", "kind": "pass"},
        {"ruleId": "s", "suppressions": [{"kind": "inSource"}]},
        {"ruleId": "r", "suppressions": [{"kind": "external", "status": "rejected"}]},   # rejected: still counts
        {"ruleId": "a", "baselineState": "absent"},
    ]
    p = tmp_path / "r.sarif"
    p.write_text(json.dumps(data), encoding="utf-8")
    assert count_findings(p, "sarif") == (3, None)


@pytest.mark.parametrize("content", ["not json", "{}", '{"runs": 5}', ""])
def test_bad_sarif_is_a_problem(tmp_path, content):
    p = tmp_path / "r.sarif"
    p.write_text(content, encoding="utf-8")
    n, problem = count_findings(p, "sarif")
    assert n is None and problem


def test_missing_result_is_a_problem(tmp_path):
    n, problem = count_findings(tmp_path / "nope.sarif", "sarif")
    assert n is None and "no result file" in problem


def test_junit(tmp_path):
    p = tmp_path / "r.xml"
    p.write_text('<testsuites><testsuite><testcase name="a"/><testcase name="b"><failure/></testcase>'
                 '<testcase name="c"><error/></testcase></testsuite></testsuites>', encoding="utf-8")
    assert count_findings(p, "junit") == (2, None)
    p.write_text('<testsuite><testcase name="a"/></testsuite>', encoding="utf-8")
    assert count_findings(p, "junit") == (0, None)


@pytest.mark.parametrize("content", [
    "<html/>",
    "<testsuite><unclosed></testsuite>",
    '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "x">]><testsuite>&a;</testsuite>',
])
def test_bad_junit_is_a_problem(tmp_path, content):
    p = tmp_path / "r.xml"
    p.write_text(content, encoding="utf-8")
    n, problem = count_findings(p, "junit")
    assert n is None and problem


# ------------------------------------------------------------------------------------------------- decide

def test_advisory_runs_every_job_baseline_first():
    cat = cat_from(GOOD)
    d = decide.decide(cat, load_fixture("none.json"), [])
    assert d.mode == "advisory"
    assert d.run == ["gitleaks", "snyk", "zap"]


@pytest.mark.parametrize("fixture, review", [("none.json", False), ("low.json", False), ("high.json", True)])
def test_review_follows_risk(fixture, review):
    d = decide.decide(cat_from(GOOD), load_fixture(fixture), [])
    assert d.review_required is review, d


def test_review_risk_is_the_clients_choice():
    cat = cat_from(GOOD.replace('baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\nreview_risk = "medium"'))
    assert decide.decide(cat, load_fixture("medium.json"), []).review_required


def test_missing_assessment_fails_safe():
    d = decide.decide(cat_from(GOOD), None, ["cannot read assessment.json"])
    assert d.review_required and d.problems and d.risk == "critical"
    assert d.run == ["gitleaks", "snyk", "zap"]


def test_broken_catalogue_still_runs_what_it_can():
    cat = cat_from('schema = 1\n[settings]\nbaseline = ["gone", "a"]\n[jobs.a]\n[jobs.b]\n')
    d = decide.decide(cat, load_fixture("none.json"), [])
    assert d.run == ["a", "b"] and d.problems and d.review_required


def test_decide_cli_writes_outputs(tmp_path, write_json):
    a = write_json(load_fixture("high.json"))
    out, gh = tmp_path / "decision.json", tmp_path / "gh.txt"
    rc = decide.main(["--catalogue", str(EXAMPLE), "--assessment", str(a), "--out", str(out),
                      "--github-output", str(gh), "--advisory"])
    assert rc == 0
    lines = dict(line.split("=", 1) for line in gh.read_text(encoding="utf-8").splitlines())
    assert json.loads(lines["run"]) == ["gitleaks", "snyk", "zap"] and lines["review"] == "true"
    # the workflow conditions test the quoted id, so `snyk` never matches `snyk-iac`
    assert '"snyk"' in lines["run"]
    assert json.loads(out.read_text(encoding="utf-8"))["mode"] == "advisory"
    # without --advisory the example catalogue enforces: the baseline first, only chosen jobs after it
    assert decide.main(["--catalogue", str(EXAMPLE), "--assessment", str(a), "--out", str(out),
                        "--github-output", str(gh)]) == 0
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["mode"] == "enforce" and d["run"][0] == "gitleaks" and set(d["run"]) <= {"gitleaks", "snyk", "zap"}
    assert all(j in d["would_run"] for j in d["run"])


def test_decide_cli_fails_on_bad_assessment(tmp_path):
    bad = tmp_path / "a.json"
    bad.write_text("nope", encoding="utf-8")
    gh = tmp_path / "gh.txt"
    assert decide.main(["--catalogue", str(EXAMPLE), "--assessment", str(bad), "--github-output", str(gh)]) == 1
    assert "review=true" in gh.read_text(encoding="utf-8")


# ------------------------------------------------------------------------------------------------- gate

def run_gate(tmp_path, needs, fixture="none.json", catalogue=GOOD):
    cat = cat_from(catalogue)
    return client_gate.evaluate(cat, load_fixture(fixture), [], tmp_path / "results", needs)


def clean_results(tmp_path):
    put(tmp_path / "results", "gitleaks", "gitleaks.sarif", sarif(0))
    put(tmp_path / "results", "snyk", "snyk.sarif", sarif(0))


def test_gate_passes_when_everything_ran_clean(tmp_path):
    clean_results(tmp_path)
    problems, rows = run_gate(tmp_path, ok_needs())
    assert problems == []
    assert [r[3] for r in rows] == ["passed", "passed", "passed"]


@pytest.mark.parametrize("job, state", [("gitleaks", "skipped"), ("snyk", "cancelled"), ("zap", "failure"),
                                        ("decide", "failure")])
def test_gate_fails_on_job_state(tmp_path, job, state):
    clean_results(tmp_path)
    problems, _ = run_gate(tmp_path, ok_needs(**{job: state}))
    assert any(job in p for p in problems), problems


def test_gate_fails_when_a_job_is_not_wired_in(tmp_path):
    clean_results(tmp_path)
    needs = ok_needs()
    del needs["snyk"]
    problems, _ = run_gate(tmp_path, needs)
    assert any("snyk" in p and "missing" in p for p in problems)


def test_gate_fails_without_result_file(tmp_path):
    put(tmp_path / "results", "gitleaks", "gitleaks.sarif", sarif(0))
    problems, rows = run_gate(tmp_path, ok_needs())
    assert any("snyk" in p and "no result file" in p for p in problems)


def test_gate_reads_only_the_jobs_own_artifact(tmp_path):
    put(tmp_path / "results", "gitleaks", "gitleaks.sarif", sarif(0))
    put(tmp_path / "results", "gitleaks", "snyk.sarif", sarif(0))     # snyk's file in gitleaks' artifact
    (tmp_path / "results" / "snyk.sarif").write_text(json.dumps(sarif(0)), encoding="utf-8")
    problems, _ = run_gate(tmp_path, ok_needs())
    assert any("snyk" in p for p in problems)


def test_findings_fail_unless_the_client_allows_them(tmp_path):
    clean_results(tmp_path)
    put(tmp_path / "results", "snyk", "snyk.sarif", sarif(3))
    problems, rows = run_gate(tmp_path, ok_needs(snyk="failure"))
    assert any("3 finding" in p for p in problems)
    relaxed = GOOD.replace('baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\nfail_on_findings = false')
    problems, rows = run_gate(tmp_path, ok_needs(snyk="failure"), catalogue=relaxed)
    assert problems == [] and rows[1][3] == "findings"


def test_failed_job_with_clean_report_is_an_error(tmp_path):
    clean_results(tmp_path)
    problems, rows = run_gate(tmp_path, ok_needs(snyk="failure"))
    assert rows[1][3] == "error" and problems


def test_review_required_needs_the_review_job(tmp_path):
    clean_results(tmp_path)
    problems, _ = run_gate(tmp_path, ok_needs(), fixture="high.json")
    assert any("human review required" in p for p in problems)
    problems, _ = run_gate(tmp_path, ok_needs(human_review="skipped"), fixture="high.json")
    assert any("human review required" in p for p in problems)
    problems, _ = run_gate(tmp_path, ok_needs(human_review="success"), fixture="high.json")
    assert problems == []


# change-intel's own checks (--check JOB=PATH): the merge check and the dependency check

CHECKS = {"change-intel-merge": "merge.json", "change-intel-deps": "dependencies.json"}


def write_checks(tmp_path, needs: dict, reports: dict | None = None, fingerprint: bool = True) -> list[str]:
    """Each check's report in its artifact folder, its job in `needs` (with its fingerprint); returns the --check
    items. `reports`: job -> report (default: no review)."""
    items = []
    for job, name in CHECKS.items():
        d = tmp_path / "results" / job
        d.mkdir(parents=True, exist_ok=True)
        r = (reports or {}).get(job, {"review_required": False, "reasons": []})
        if r is not None:
            (d / name).write_text(r if isinstance(r, str) else json.dumps(r), encoding="utf-8")
        needs[job] = {"result": "success",
                      "outputs": {"result-sha256": sha(d / name)} if fingerprint and r is not None else {}}
        items.append(f"{job}={d / name}")
    return items


def gate_checks(tmp_path, needs, items, fixture="none.json", require=True):
    return client_gate.evaluate(cat_from(GOOD), load_fixture(fixture), [], tmp_path / "results",
                                with_fingerprints(tmp_path, needs), require_fingerprints=require, checks=items)


def test_checks_without_review_pass(tmp_path):
    clean_results(tmp_path)
    needs = ok_needs()
    items = write_checks(tmp_path, needs)
    problems, rows = gate_checks(tmp_path, needs, items)
    assert problems == []
    assert [(r[1], r[2], r[3]) for r in rows[3:]] == [("change-intel-merge", "change-intel check", "passed"),
                                                      ("change-intel-deps", "change-intel check", "passed")]


def test_a_check_that_asks_for_review_needs_the_review_job(tmp_path):
    clean_results(tmp_path)
    needs = ok_needs()
    review = {"review_required": True, "reasons": ["pr-7: [high] control_gap: new route without the CSRF check"]}
    items = write_checks(tmp_path, needs, {"change-intel-merge": review})
    problems, rows = gate_checks(tmp_path, needs, items)            # risk none: only the merge check asks
    assert rows[3][3] == "review required"
    assert any("human review required" in p and "change-intel-merge: pr-7" in p for p in problems), problems
    needs["human-review"] = {"result": "success"}
    assert gate_checks(tmp_path, needs, items)[0] == []


@pytest.mark.parametrize("state", ["failure", "skipped", "cancelled", None])
def test_a_check_job_that_did_not_succeed_fails(tmp_path, state):
    clean_results(tmp_path)
    needs = ok_needs(human_review="success")
    items = write_checks(tmp_path, needs)
    if state is None:
        del needs["change-intel-deps"]                              # not wired into the gate's `needs`
    else:
        needs["change-intel-deps"]["result"] = state
    problems, rows = gate_checks(tmp_path, needs, items)
    assert any("change-intel-deps" in p and repr(state or "missing") in p for p in problems), problems


@pytest.mark.parametrize("report", [None, "not json", {"reasons": []}, {"review_required": "no"}, []])
def test_a_missing_or_invalid_check_report_fails(tmp_path, report):
    clean_results(tmp_path)
    needs = ok_needs(human_review="success")
    items = write_checks(tmp_path, needs, {"change-intel-merge": report})
    problems, rows = gate_checks(tmp_path, needs, items)
    assert rows[3][3] == "no result" and any("no readable report" in p for p in problems), problems


def test_a_replaced_check_report_is_not_trusted(tmp_path):
    clean_results(tmp_path)
    needs = ok_needs()
    review = {"review_required": True, "reasons": ["pyyaml 5.3.1: reachable at app.py:182"]}
    items = write_checks(tmp_path, needs, {"change-intel-deps": review})
    path = tmp_path / "results" / "change-intel-deps" / "dependencies.json"
    path.write_text(json.dumps({"review_required": False, "reasons": []}), encoding="utf-8")   # forged: no review
    problems, rows = gate_checks(tmp_path, needs, items)
    assert rows[4][3] == "untrusted result" and any("not the file the job wrote" in p for p in problems)
    # without a fingerprint the report is trusted only when fingerprints are not required
    items = write_checks(tmp_path, needs, fingerprint=False)
    assert gate_checks(tmp_path, needs, items, require=False)[0] == []
    problems, _ = gate_checks(tmp_path, needs, items, require=True)
    assert sum("has no fingerprint" in p for p in problems) == 2


def test_bad_check_argument_fails(tmp_path):
    clean_results(tmp_path)
    problems, _ = gate_checks(tmp_path, ok_needs(), ["change-intel-merge"])
    assert any("bad --check" in p for p in problems)


def test_gate_cli_reads_checks(tmp_path, write_json, capsys):
    clean_results(tmp_path)
    a = write_json(load_fixture("none.json"))
    needs = ok_needs()
    items = write_checks(tmp_path, needs, {"change-intel-merge": {"review_required": True, "reasons": ["x"]}})
    args = ["--catalogue", str(EXAMPLE), "--assessment", str(a), "--results", str(tmp_path / "results")]
    for i in items:
        args += ["--check", i]
    assert client_gate.main(args + ["--needs-json", json.dumps(needs)]) == 1
    assert "change-intel check" in capsys.readouterr().out
    needs["human-review"] = {"result": "success"}
    assert client_gate.main(args + ["--needs-json", json.dumps(needs)]) == 0


def test_gate_cli_fails_closed_without_assessment(tmp_path):
    clean_results(tmp_path)
    needs = ok_needs(human_review="success")
    rc = client_gate.main(["--catalogue", str(EXAMPLE), "--assessment", str(tmp_path / "none.json"),
                           "--results", str(tmp_path / "results"), "--needs-json", json.dumps(needs)])
    assert rc == 1


def test_gate_cli_passes(tmp_path, write_json):
    clean_results(tmp_path)
    a = write_json(load_fixture("none.json"))
    rc = client_gate.main(["--catalogue", str(EXAMPLE), "--assessment", str(a),
                           "--results", str(tmp_path / "results"), "--needs-json", json.dumps(ok_needs())])
    assert rc == 0


# ------------------------------------------------------------------------------------------------- workflow

yaml = pytest.importorskip("yaml")


def load_wf() -> dict:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    if True in data:
        data["on"] = data.pop(True)
    return data


def test_example_workflow_matches_example_catalogue():
    wf, cat = load_wf(), client_catalogue.load(EXAMPLE)
    jobs = wf["jobs"]
    assert wf["permissions"] == {}
    for jid, job in cat.jobs.items():
        spec = jobs[job.job]
        assert spec["needs"] == "decide", jid
        if jid in cat.baseline:
            assert spec["if"] == "${{ !cancelled() }}", jid
        else:
            assert f"contains(needs.decide.outputs.run, '\"{jid}\"')" in spec["if"], jid
            assert "needs.decide.result != 'success'" in spec["if"], jid     # fail safe: runs when decide failed
        if job.results:
            up = [s for s in spec["steps"] if "upload-artifact" in str(s.get("uses", ""))]
            assert up and up[0]["with"]["name"] == f"change-intel-result-{jid}"
            assert up[0]["with"]["path"] == job.results and up[0]["if"] == "${{ !cancelled() }}"
            # the fingerprint of the same file, as the job output the gate checks
            fp = [s for s in spec["steps"] if s.get("id") == "change-intel-fingerprint"]
            assert fp and f"sha256sum {job.results}" in fp[0]["run"] and fp[0]["if"] == "${{ !cancelled() }}", jid
            assert spec["steps"].index(fp[0]) < spec["steps"].index(up[0]), jid
            assert spec["outputs"] == {"result-sha256": "${{ steps.change-intel-fingerprint.outputs.sha256 }}"}, jid
    gate = jobs["gate"]
    assert gate["if"] == "always()"
    assert set(gate["needs"]) == {"decide", "human-review", *CHECKS} | {j.job for j in cat.jobs.values()}
    assert "--require-fingerprints" in gate["steps"][-1]["run"]
    # decide fingerprints what it hands over, after the last file is written and before the upload
    steps = jobs["decide"]["steps"]
    names = [s.get("id") or s.get("name") for s in steps]
    fp = names.index("fingerprint")
    assert names.index("Changed lines (for findings = \"new\")") < fp < names.index("Hand the assessment to the gate")
    assert "for f in assessment.json changes.diff" in steps[fp]["run"]
    assert jobs["decide"]["outputs"]["handover"] == "${{ steps.fingerprint.outputs.files }}"


def test_example_wires_change_intel_checks():
    """change-intel-merge / change-intel-deps: rules only in the image, fingerprinted report, review -> human-review,
    report -> the gate's --check."""
    jobs = load_wf()["jobs"]
    gate_run = jobs["gate"]["steps"][-1]["run"]
    review = jobs["human-review"]
    for job, name in CHECKS.items():
        spec = jobs[job]
        assert "needs" not in spec, job                    # does not wait for decide; runs on every pull request
        step = "merge" if "merge" in job else "deps"
        assert spec["outputs"] == {"review": f"${{{{ steps.{step}.outputs.review_required }}}}",
                                   "result-sha256": "${{ steps.fingerprint.outputs.sha256 }}"}, job
        runs = "\n".join(s.get("run", "") for s in spec["steps"])
        script = "run_merge.py" if "merge" in job else "run_deps.py"
        assert f"/opt/change-intel/ci/{script} --engine-cmd change-intel" in runs and "--model" not in runs, job
        up = next(s for s in spec["steps"] if "upload-artifact" in str(s.get("uses", "")))
        fp = next(s for s in spec["steps"] if s.get("id") == "fingerprint")
        folder = up["with"]["path"].replace("${{ runner.temp }}", "$RUNNER_TEMP")
        assert up["with"]["name"] == job and f'f="{folder}/{name}"' in fp["run"], job
        assert spec["steps"].index(fp) < spec["steps"].index(up) and fp["if"] == up["if"] == "${{ !cancelled() }}"
        assert f'--check "{job}=$RUNNER_TEMP/results/{job}/{name}"' in gate_run, job
        assert job in jobs["gate"]["needs"] and job in review["needs"], job
        assert f"needs.{job}.outputs.review == 'true'" in review["if"], job
    assert jobs["change-intel-merge"]["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert jobs["change-intel-deps"]["permissions"] == {"contents": "read"}


def test_example_fingerprint_step_writes_the_handover_format(tmp_path):
    """Run decide's fingerprint step (bash) and parse its output the way the gate does."""
    import os
    import shutil
    import subprocess
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    step = next(s for s in load_wf()["jobs"]["decide"]["steps"] if s.get("id") == "fingerprint")
    ci = tmp_path / "ci"
    ci.mkdir()
    (ci / "assessment.json").write_text('{"risk_level": "none"}', encoding="utf-8")
    (ci / "decision.json").write_text("{}", encoding="utf-8")         # not handed over: not listed
    out = tmp_path / "out"
    env = {**os.environ, "RUNNER_TEMP": str(tmp_path).replace("\\", "/"),
           "GITHUB_OUTPUT": str(out).replace("\\", "/")}
    if subprocess.run([bash, "-c", step["run"]], env=env, capture_output=True).returncode != 0:
        pytest.skip("bash here cannot run the step")
    line = out.read_text(encoding="utf-8").strip()
    assert line.startswith("files=")
    got = client_gate.parse_handover(line[len("files="):])
    assert got == {"assessment.json": sha(ci / "assessment.json")}


def test_example_workflow_reads_the_catalogue_from_the_base_branch():
    jobs = load_wf()["jobs"]
    decide_run = "\n".join(s.get("run", "") for s in jobs["decide"]["steps"])
    assert 'git show "origin/$BASE_REF:.change-intel/catalogue.toml"' in decide_run
    co = jobs["gate"]["steps"][0]
    assert co["with"]["ref"] == "${{ github.base_ref }}"


def test_example_workflow_hardening():
    wf = load_wf()
    text = WORKFLOW.read_text(encoding="utf-8")
    for name, job in wf["jobs"].items():
        assert "permissions" in job, name
        for s in job.get("steps", []):
            if "uses" in s:
                assert "@" in s["uses"] and len(s["uses"].split("@")[1].split()[0]) == 40, s["uses"]
            if "actions/checkout" in s.get("uses", ""):
                assert s["with"]["persist-credentials"] is False, name
            assert "${{" not in s.get("run", ""), (name, s.get("name"))
    review = wf["jobs"]["human-review"]
    assert "select(. != env.AUTHOR)" in review["steps"][0]["run"]
    assert "@sha256:" in wf["env"]["CHANGE_INTEL_IMAGE"]
    assert "secrets.CHANGE_INTEL_MODEL_KEY" in text


# ------------------------------------------------------------------------------------------------- new findings only

from client_results import is_new_finding, load_changed_lines, parse_changed_lines  # noqa: E402

DIFF = """\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -12,0 +13,2 @@ def a():
+    x = 1
+    y = 2
@@ -40 +42 @@ def b():
-    old
+    new
@@ -90,3 +91,0 @@ def c():
-    gone
-    gone
-    gone
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -3,0 +4 @@ flask==3.1.3
+pyyaml==5.3.1
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"
--- "a/caf\\303\\251.py"
+++ "b/caf\\303\\251.py"
@@ -1 +1 @@
-a
+b
"""


def test_changed_lines_from_a_zero_context_diff():
    ch = parse_changed_lines(DIFF)
    assert ch["app.py"] == {13, 14, 42, 91, 92}            # added, replaced, both sides of a deletion
    assert ch["requirements.txt"] == {4}
    assert "old.py" not in ch                              # deleted: nothing of it can be scanned
    assert ch["logo.png"] is None                          # binary: the whole file
    assert ch["café.py"] == {1}


@pytest.mark.parametrize("planted", [
    "+++ b/elsewhere.py",                      # an added line "++ b/elsewhere.py" looks like a file header
    "+x +++ b/elsewhere.py",              # a Unicode line separator inside an added line
    "+x\x0c+++ b/elsewhere.py",                # a form feed
    "+x\r+++ b/elsewhere.py",                  # a lone CR
    "+x\x85@@ -1 +900,50 @@",                  # a NEL followed by a fake hunk header
    "+@@ -1 +900,50 @@",                       # an added line that starts with "@@"
])
def test_lines_the_pr_wrote_are_never_diff_headers(planted):
    # The PR writes these lines: none may move its later changes to another file or add fake lines.
    diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
            f"@@ -1,0 +2 @@\n{planted}\n@@ -50,0 +60,3 @@\n+bad\n+bad\n+bad\n")
    assert parse_changed_lines(diff) == {"app.py": {2, 60, 61, 62}}


def test_hunk_body_with_context_lines_and_no_newline_marker():
    diff = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,3 +1,3 @@\n a\n--- b\n+++ c\n"
            " d\n\\ No newline at end of file\ndiff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -5 +5 @@\n-x\n+y\n")
    assert parse_changed_lines(diff) == {"a.py": {1, 2, 3}, "b.py": {5}}


def finding(uri=None, start=None, end=None, **extra) -> dict:
    loc: dict = {}
    if uri is not None:
        loc["artifactLocation"] = {"uri": uri}
    if start is not None:
        loc["region"] = {"startLine": start, **({"endLine": end} if end else {})}
    r = {"ruleId": "r", "message": {"text": "m"}, **extra}
    if loc:
        r["locations"] = [{"physicalLocation": loc}]
    return r


CH = {"app.py": {13, 14, 42}, "requirements.txt": {4}, "src/api/views.py": {7}, "logo.png": None}


@pytest.mark.parametrize("r, new", [
    (finding("app.py", 13), True),                                   # on an added line
    (finding("app.py", 10, 14), True),                               # a region that overlaps one
    (finding("app.py", 100), False),                                 # changed file, unchanged line
    (finding("other.py", 13), False),                                # unchanged file
    (finding("app.py"), True),                                       # changed file, no line
    (finding("file:///home/runner/work/r/r/requirements.txt"), True),  # OSV: absolute, file level
    (finding("file:///home/runner/work/r/r/app.py", 42), True),
    (finding("file:///C:/w/r/app.py", 99), False),
    (finding("api/views.py", 7), True),                              # scanner run in a subfolder
    (finding("./app.py", 14), True),
    (finding("app%2Epy", 14), True),                                 # percent-encoded
    (finding("logo.png", 1), True),                                  # binary: every line
    (finding(), True),                                               # nothing to place it by
    (finding("other.py", 1, relatedLocations=[{"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                                       "region": {"startLine": 42}}}]), True),
    (finding("other.py", 1, codeFlows=[{"threadFlows": [{"locations": [
        {"location": {"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 13}}}}]}]}]),
     True),                                                          # the source of a taint flow changed
])
def test_which_findings_are_new(r, new):
    assert is_new_finding(r, {}, CH) is new


def test_location_by_artifact_index():
    run = {"artifacts": [{"location": {"uri": "other.py"}}, {"location": {"uri": "app.py"}}]}
    r = {"locations": [{"physicalLocation": {"artifactLocation": {"index": 1}, "region": {"startLine": 13}}}]}
    assert is_new_finding(r, run, CH) is True
    r["locations"][0]["physicalLocation"]["artifactLocation"]["index"] = 0
    assert is_new_finding(r, run, CH) is False
    r["locations"][0]["physicalLocation"]["artifactLocation"]["index"] = -1     # OSV writes -1: unplaced
    assert is_new_finding(r, run, CH) is True


def test_counts_all_and_new(tmp_path):
    log = {"runs": [{"results": [finding("app.py", 13), finding("app.py", 100), finding("other.py", 1),
                                 finding("app.py", 14, kind="pass")]}]}
    f = tmp_path / "x.sarif"
    f.write_text(json.dumps(log), encoding="utf-8")
    assert count_findings(f, "sarif") == (3, None)
    assert count_findings(f, "sarif", CH) == ((3, 1), None)


def test_unreadable_diff(tmp_path):
    assert load_changed_lines(tmp_path / "none.diff")[0] is None


NEW_ONLY = GOOD.replace('baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\nfindings = "new"')


def test_catalogue_findings_setting():
    cat = cat_from(NEW_ONLY)
    assert cat.errors == [] and cat.findings == "new"
    assert cat.counts_new_only(cat.jobs["snyk"]) and not cat.counts_new_only(cat.jobs["zap"])
    assert cat_from(GOOD).findings == "all"
    per_job = cat_from(NEW_ONLY.replace('[jobs.snyk]\n', '[jobs.snyk]\nfindings = "all"\n'))
    assert not per_job.counts_new_only(per_job.jobs["snyk"])
    assert any("settings.findings" in e for e in cat_from(NEW_ONLY.replace('"new"', '"some"')).errors)
    bad = cat_from(GOOD.replace('[jobs.zap]\n', '[jobs.zap]\nfindings = "new"\n'))
    assert any("needs format" in e for e in bad.errors)


def test_gate_with_new_findings_only(tmp_path):
    clean_results(tmp_path)
    old = {"runs": [{"results": [finding("app.py", 100), finding("other.py", 3)]}]}
    put(tmp_path / "results", "snyk", "snyk.sarif", old)
    cat = cat_from(NEW_ONLY)
    # the scanner exits 1 on any finding: old findings alone still pass
    problems, rows = client_gate.evaluate(cat, load_fixture("none.json"), [], tmp_path / "results",
                                          ok_needs(snyk="failure"), changed=CH)
    assert problems == [] and rows[1][3] == "old findings only" and rows[1][6] == "0 new of 2"
    # one new finding fails
    old["runs"][0]["results"].append(finding("app.py", 42))
    put(tmp_path / "results", "snyk", "snyk.sarif", old)
    problems, rows = client_gate.evaluate(cat, load_fixture("none.json"), [], tmp_path / "results",
                                          ok_needs(snyk="failure"), changed=CH)
    assert any("1 new finding" in p for p in problems) and rows[1][6] == "1 new of 3"
    # no diff: every finding counts (fail safe)
    problems, rows = client_gate.evaluate(cat, load_fixture("none.json"), [], tmp_path / "results",
                                          ok_needs(snyk="failure"))
    assert any("3 finding" in p for p in problems)


def test_gate_cli_with_diff(tmp_path, capsys):
    clean_results(tmp_path)
    put(tmp_path / "results", "snyk", "snyk.sarif", {"runs": [{"results": [finding("app.py", 100)]}]})
    cat = tmp_path / "catalogue.toml"
    cat.write_text(NEW_ONLY, encoding="utf-8")
    diff = tmp_path / "changes.diff"
    diff.write_text(DIFF, encoding="utf-8")
    base = ["--catalogue", str(cat), "--assessment", str(FIXTURES / "none.json"), "--results",
            str(tmp_path / "results"), "--needs-json", json.dumps(ok_needs(snyk="failure"))]
    assert client_gate.main(base + ["--diff", str(diff)]) == 0
    assert "0 new of 1" in capsys.readouterr().out
    assert client_gate.main(base) == 1
    assert "every finding counts" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------------- fingerprints
# A job that runs the PR's code can take the run's artifact token and replace another job's artifact; it cannot
# change another job's outputs. The gate trusts a file only when it matches its job's SHA-256 output.

import hashlib  # noqa: E402


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def with_fingerprints(tmp_path, needs: dict, jobs=("gitleaks", "snyk")) -> dict:
    for jid in jobs:
        f = tmp_path / "results" / f"change-intel-result-{jid}" / f"{jid}.sarif"
        needs[jid]["outputs"] = {"result-sha256": sha(f)}
    return needs


def gate_rows(tmp_path, needs, require):
    return client_gate.evaluate(cat_from(GOOD), load_fixture("none.json"), [], tmp_path / "results", needs,
                                require_fingerprints=require)


def test_results_that_match_their_fingerprints_pass(tmp_path):
    clean_results(tmp_path)
    problems, rows = gate_rows(tmp_path, with_fingerprints(tmp_path, ok_needs()), require=True)
    assert problems == [] and [r[3] for r in rows] == ["passed", "passed", "passed"]


def test_a_replaced_result_fails(tmp_path):
    put(tmp_path / "results", "gitleaks", "gitleaks.sarif", sarif(0))
    put(tmp_path / "results", "snyk", "snyk.sarif", sarif(2))           # what snyk wrote: 2 findings
    needs = with_fingerprints(tmp_path, ok_needs())
    put(tmp_path / "results", "snyk", "snyk.sarif", sarif(0))           # replaced by another job: clean
    assert gate_rows(tmp_path, ok_needs(), require=False)[0] == []      # without fingerprints it would pass
    for require in (False, True):                                       # a fingerprint is checked whenever given
        problems, rows = gate_rows(tmp_path, needs, require)
        assert rows[1][3] == "untrusted result" and any("not the file the job wrote" in p for p in problems)


def test_missing_fingerprints_fail_only_when_required(tmp_path):
    clean_results(tmp_path)
    assert gate_rows(tmp_path, ok_needs(), require=False)[0] == []
    problems, rows = gate_rows(tmp_path, ok_needs(), require=True)
    assert [r[3] for r in rows] == ["untrusted result", "untrusted result", "passed"]   # zap: exit, no file
    assert all("has no fingerprint" in p for p in problems) and len(problems) == 2


@pytest.mark.parametrize("bad", ["", "not-a-sha", "0" * 64])
def test_a_result_the_job_did_not_write_is_not_trusted(tmp_path, bad):
    # empty: the job wrote no file (its fingerprint step found none), yet a file is there: someone else uploaded it
    clean_results(tmp_path)
    needs = with_fingerprints(tmp_path, ok_needs())
    needs["snyk"]["outputs"]["result-sha256"] = bad
    problems, rows = gate_rows(tmp_path, needs, require=True)
    assert rows[1][3] == "untrusted result" and problems


def test_a_missing_result_is_reported_as_missing_not_untrusted(tmp_path):
    put(tmp_path / "results", "gitleaks", "gitleaks.sarif", sarif(0))
    needs = with_fingerprints(tmp_path, ok_needs(), jobs=("gitleaks",))
    problems, rows = gate_rows(tmp_path, needs, require=True)
    assert rows[1][3] == "no result" and any("no result file" in p for p in problems)


def handover_setup(tmp_path, assessment="none.json", diff: str | None = DIFF):
    """decide's artifact (assessment.json, changes.diff) and its honest `handover` output."""
    d = tmp_path / "results" / "change-intel-decision"
    d.mkdir(parents=True)
    (d / "assessment.json").write_bytes((FIXTURES / assessment).read_bytes())
    parts = [f"assessment.json={sha(d / 'assessment.json')}"]
    if diff is not None:
        (d / "changes.diff").write_text(diff, encoding="utf-8")
        parts.append(f"changes.diff={sha(d / 'changes.diff')}")
    cat = tmp_path / "catalogue.toml"
    cat.write_text(NEW_ONLY, encoding="utf-8")
    return d, cat, " ".join(parts)


def gate_cli(tmp_path, d, cat, needs, *extra):
    return client_gate.main(["--catalogue", str(cat), "--assessment", str(d / "assessment.json"), "--results",
                             str(tmp_path / "results"), "--needs-json", json.dumps(needs),
                             "--diff", str(d / "changes.diff"), *extra])


def test_cli_trusts_an_honest_handover(tmp_path, capsys):
    d, cat, handover = handover_setup(tmp_path)
    clean_results(tmp_path)
    put(tmp_path / "results", "snyk", "snyk.sarif", {"runs": [{"results": [finding("app.py", 100)]}]})  # old
    needs = with_fingerprints(tmp_path, ok_needs(snyk="failure"))
    needs["decide"]["outputs"] = {"handover": handover}
    assert gate_cli(tmp_path, d, cat, needs, "--require-fingerprints") == 0
    out = capsys.readouterr().out
    assert "0 new of 1" in out and "not fingerprinted" not in out


def test_cli_fails_on_a_replaced_diff(tmp_path, capsys):
    # the PR's finding is on a line it changed (app.py:13); a forged empty diff would make it "old"
    d, cat, handover = handover_setup(tmp_path)
    clean_results(tmp_path)
    put(tmp_path / "results", "snyk", "snyk.sarif", {"runs": [{"results": [finding("app.py", 13)]}]})
    needs = with_fingerprints(tmp_path, ok_needs(snyk="failure"))
    (d / "changes.diff").write_text("", encoding="utf-8")                  # replaced
    assert gate_cli(tmp_path, d, cat, needs) == 0                          # what the forgery buys without fingerprints
    assert "not fingerprinted" in capsys.readouterr().out
    needs["decide"]["outputs"] = {"handover": handover}
    assert gate_cli(tmp_path, d, cat, needs) == 1
    out = capsys.readouterr().out
    assert "changes.diff is not the file decide wrote" in out and "found 1 problem" in out   # and every finding counts


def test_cli_ignores_a_diff_decide_did_not_write(tmp_path, capsys):
    d, cat, handover = handover_setup(tmp_path, diff=None)                # decide could not fetch the merge commit
    (d / "changes.diff").write_text("", encoding="utf-8")                  # someone uploaded one anyway
    clean_results(tmp_path)
    put(tmp_path / "results", "snyk", "snyk.sarif", {"runs": [{"results": [finding("app.py", 100)]}]})
    needs = with_fingerprints(tmp_path, ok_needs(snyk="failure"))
    needs["decide"]["outputs"] = {"handover": handover}
    assert gate_cli(tmp_path, d, cat, needs) == 1                          # every finding counts
    assert "decide handed over no diff" in capsys.readouterr().out


def test_cli_fails_on_a_replaced_assessment(tmp_path, capsys):
    d, cat, handover = handover_setup(tmp_path, assessment="high.json")    # decide: high risk, review required
    (d / "assessment.json").write_bytes((FIXTURES / "none.json").read_bytes())   # forged: risk none
    clean_results(tmp_path)
    needs = with_fingerprints(tmp_path, ok_needs())                        # no human-review: it was rejected
    assert gate_cli(tmp_path, d, cat, needs) == 0                          # what the forgery buys without fingerprints
    capsys.readouterr()
    needs["decide"]["outputs"] = {"handover": handover}
    assert gate_cli(tmp_path, d, cat, needs) == 1
    out = capsys.readouterr().out
    assert "assessment.json is not the file decide wrote" in out and "A reviewer has not approved the change yet" in out


def test_cli_requires_a_handover_when_asked(tmp_path, capsys):
    d, cat, _ = handover_setup(tmp_path)
    clean_results(tmp_path)
    needs = with_fingerprints(tmp_path, ok_needs())
    assert gate_cli(tmp_path, d, cat, needs, "--require-fingerprints") == 1
    assert "assessment.json has no fingerprint" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------------- selection rule (14.2)

SEL = """
schema = 1
[settings]
baseline = ["gitleaks"]
[jobs.gitleaks]
profile = "gitleaks"
results = "g.sarif"
[jobs.snyk]
profile = "snyk-open-source"
results = "s.sarif"
[jobs.fortify]
profile = "fortify-sast"
[jobs.zap]
profile = "zap-baseline"
"""


def _assessment(risk="none", cats=(), unconfirmed=(), flags=(), added=()):
    return {"risk_level": risk, "deterministic_floor": "none", "signals": [],
            "categories": [{"name": c} for c in cats], "unconfirmed_areas": [{"name": c} for c in unconfirmed],
            "facts": {"flags": list(flags)}, "tests": {"baseline": [], "added": list(added)}}


def test_choose_follows_our_selection_rule():
    cat = cat_from(SEL)
    sif = decide.stands_in_for(cat)
    assert decide.choose(cat, _assessment(), sif) == {"gitleaks": "baseline"}
    got = decide.choose(cat, _assessment(flags=["deps.changed"]), sif)
    assert got["snyk"].startswith("trigger: deps.changed") and "fortify" not in got
    got = decide.choose(cat, _assessment("low", cats=["input_handling"]), sif)
    assert "zap" in got and "fortify" not in got                  # fortify needs medium
    got = decide.choose(cat, _assessment("medium", unconfirmed=["input_handling"]), sif)
    assert got["fortify"].startswith("precaution") and got["zap"].startswith("precaution")
    # categories at risk none choose nothing (as ci_common.policy_matches)
    assert "zap" not in decide.choose(cat, _assessment("none", cats=["input_handling"]), sif)
    # a test the model picked selects the jobs standing in for it; a rule match in our selection does not
    picked = _assessment(added=[{"id": "sast_semgrep_deep", "reason": "model: injection"},
                                {"id": "sca_osv_scanner", "reason": "policy: dependencies at risk low"}])
    got = decide.choose(cat, picked, sif)
    assert got["fortify"] == "engine pick: sast_semgrep_deep" and "snyk" not in got
    assert decide.choose(cat, None, sif).keys() == cat.jobs.keys()  # no assessment: every job


def test_advisory_mode_reports_would_run_but_runs_everything(tmp_path):
    cat = cat_from(SEL.replace('baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\nselection = "advisory"'))
    d = decide.decide(cat, _assessment(), [])
    assert d.mode == "advisory"
    assert d.run == ["gitleaks", "snyk", "fortify", "zap"] and d.would_run == {"gitleaks": "baseline"}
    assert "no (runs anyway: advisory mode)" in decide.render(d, cat)


def test_enforce_is_the_default_and_runs_only_the_chosen_jobs():
    """Plan step 14.4: the baseline always, the rest only when the rule chooses them."""
    cat = cat_from(SEL)
    assert cat.selection == "enforce"
    d = decide.decide(cat, _assessment(), [])
    assert d.mode == "enforce" and d.run == ["gitleaks"]
    text = decide.render(d, cat)
    assert "skipped: not chosen" in text and "runs anyway" not in text
    d = decide.decide(cat, _assessment("medium", cats=["input_handling"], flags=["deps.changed"]), [])
    assert d.run[0] == "gitleaks" and {"snyk", "fortify", "zap"} <= set(d.run)


def test_enforce_fails_safe():
    cat = cat_from(SEL)
    every = ["gitleaks", "snyk", "fortify", "zap"]
    assert decide.decide(cat, None, ["cannot read assessment.json"]).run == every      # problems
    assert decide.decide(cat, {}, []).run == every                                     # no assessment
    bad = cat_from(SEL + '[jobs.extra]\nresults = "x.sarif"\n')
    bad.errors.append("catalogue: something wrong")
    assert decide.decide(bad, _assessment(), []).run == every + ["extra"]


def test_a_job_the_rule_cannot_choose_always_runs():
    """No categories, triggers or profile: never silently dropped."""
    cat = cat_from(SEL + '[jobs.custom]\nresults = "c.sarif"\n')
    d = decide.decide(cat, _assessment(), [])
    assert d.run == ["gitleaks", "custom"] and d.would_run["custom"].startswith("always")


def test_selection_setting_is_validated_and_advisory_override_only_adds():
    assert any("settings.selection" in e for e in cat_from(SEL.replace(
        'baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\nselection = "off"')).errors)
    cat = cat_from(SEL)
    assert decide.decide(cat, _assessment(), [], "advisory").run == ["gitleaks", "snyk", "fortify", "zap"]
    assert decide.decide(cat, _assessment(), [], "bogus").run == ["gitleaks"]        # unknown override: the catalogue


def test_gate_checks_only_chosen_jobs_in_enforce_mode_and_every_job_with_advisory(tmp_path):
    cat = cat_from(SEL)
    results = tmp_path / "r"
    put(results, "gitleaks", "g.sarif", sarif(0))
    needs = {"decide": {"result": "success"}, "gitleaks": {"result": "success"},
             "snyk": {"result": "skipped"}, "fortify": {"result": "skipped"}, "zap": {"result": "skipped"}}
    problems, rows = client_gate.evaluate(cat, _assessment(), [], results, needs)
    assert problems == [] and [r[0] for r in rows] == ["gitleaks"]
    problems, rows = client_gate.evaluate(cat, _assessment(), [], results, needs, advisory=True)
    assert problems and {r[0] for r in rows} >= {"snyk", "fortify", "zap"}     # skipped jobs fail when all must run
    # a job the rule chose but the workflow skipped fails
    problems, _ = client_gate.evaluate(cat, _assessment(flags=["deps.changed"]), [], results, needs)
    assert problems


@pytest.mark.parametrize("workflow", ["client-pipeline-example.yml", "change-intel.yml"])
@pytest.mark.parametrize("open_prs, expect", [
    ("", []),                                   # no open pull request at all
    ("5\n", []),                                # only this one (the demo's PR #5 failed here)
    ("5\n7\n9\n", ["7", "9"]),
    ("".join(f"{n}\n" for n in range(1, 15)), [str(n) for n in range(1, 15) if n != 5][:10]),
    ("5\nnot-a-number\n8\n", ["8"]),
])
def test_merge_job_fetch_step_tolerates_no_other_prs(tmp_path, workflow, open_prs, expect):
    """Run the real fetch step with a fake gh / git: no other open PR is not an error."""
    import os
    import shutil
    import subprocess
    import yaml
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    wf = yaml.safe_load((CI_DIR / "github" / workflow).read_text(encoding="utf-8"))
    step = next(s for job in wf["jobs"].values() for s in job.get("steps", [])
                if "other open pull requests" in s.get("run", ""))
    (tmp_path / "prs").write_text(open_prs, encoding="utf-8", newline="\n")
    posix = lambda p: str(p).replace("\\", "/")
    # shell functions win over PATH: the real gh / git are never called
    script = 'gh() { cat "$FAKE_PRS"; }\ngit() { return 0; }\n' + step["run"]
    env = {**os.environ, "RUNNER_TEMP": posix(tmp_path), "FAKE_PRS": posix(tmp_path / "prs"),
           "GH_TOKEN": "t", "REPO": "o/r", "BASE_REF": "main", "PR_NUMBER": "5", "MAX_PRS": "10"}
    if subprocess.run([bash, "-c", 'awk "BEGIN{}" && base64 --version'], env=env,
                      capture_output=True).returncode != 0:
        pytest.skip("bash here cannot run the step")
    run = subprocess.run([bash, "-c", script], env=env, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    got = (tmp_path / "others.txt").read_text(encoding="utf-8").split()
    assert got == [f"pr-{n}=refs/remotes/pr/{n}" for n in expect]


SOURCES = ("CHANGE_INTEL_OSV_URL", "CHANGE_INTEL_PYPI_URL", "CHANGE_INTEL_NPM_REGISTRY", "CHANGE_INTEL_GITHUB_URL")


def deps_step() -> dict:
    return next(s for s in load_wf()["jobs"]["change-intel-deps"]["steps"] if s.get("id") == "deps")


def test_example_deps_job_passes_mirrors_and_pack_by_name():
    """D3: mirrors from secrets or variables, the pack from a variable; values reach docker through -e NAME only."""
    step = deps_step()
    for name in SOURCES:
        assert step["env"][name] == f"${{{{ secrets.{name} || vars.{name} }}}}"
        assert f"-e {name} " in step["run"] or f"-e {name}\n" in step["run"]
    assert step["env"]["CHANGE_INTEL_ADVISORY_PACK"] == "${{ vars.CHANGE_INTEL_ADVISORY_PACK }}"
    assert "-e CHANGE_INTEL_ADVISORY_PACK " in step["run"]
    assert "${{" not in step["run"]
    assert '"$CHANGE_INTEL_ADVISORY_PACK:$CHANGE_INTEL_ADVISORY_PACK:ro"' in step["run"]
    # only the dependency job sees them: the merge check and the model's job need no package sources
    for name, job in load_wf()["jobs"].items():
        if name != "change-intel-deps":
            assert "CHANGE_INTEL_OSV_URL" not in str(job), name


@pytest.mark.parametrize("pack, ok, mounted", [
    (None, True, False),
    ("relative/pack", False, False),
    ("missing", False, False),
    ("good", True, True),
])
def test_example_deps_step_checks_the_pack(tmp_path, pack, ok, mounted):
    """Run the real step with git / docker as shell functions: a pack that is set but absent fails the job."""
    import os
    import shutil
    import subprocess
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    posix = lambda p: str(p).replace("\\", "/")
    calls = tmp_path / "docker.txt"
    good = tmp_path / "good"
    good.mkdir()
    (good / "manifest.json").write_text("{}", encoding="utf-8")
    value = {None: "", "relative/pack": "relative/pack", "missing": posix(tmp_path / "nope"),
             "good": posix(good)}[pack]
    if pack in ("missing", "good") and not value.startswith("/"):
        # a Windows path (C:/...) is not absolute to the step's check; Git Bash knows it as /c/...
        value = "/" + value[0].lower() + value[2:]
        if subprocess.run([bash, "-c", f'[ -d "{value}" ] || [ "{pack}" = missing ]'],
                          capture_output=True).returncode != 0:
            pytest.skip("bash here does not map drive paths")
    script = ('git() { echo base; }\ndocker() { printf "%s\n" "$@" >> "$CALLS"; }\n' + deps_step()["run"])
    out = tmp_path / "out"
    out.mkdir()
    (out / "section.md").write_text("x", encoding="utf-8")
    env = {**os.environ, "RUNNER_TEMP": posix(tmp_path), "GITHUB_WORKSPACE": posix(tmp_path),
           "GITHUB_OUTPUT": posix(tmp_path / "o"), "GITHUB_STEP_SUMMARY": posix(tmp_path / "s"),
           "CALLS": posix(calls), "CHANGE_INTEL_IMAGE": "img", "BASE_REF": "main", "HEAD_SHA": "h",
           "CHANGE_INTEL_ADVISORY_PACK": value}
    script = script.replace('"$RUNNER_TEMP/deps/section.md"', f'"{posix(out)}/section.md"')
    run = subprocess.run([bash, "-c", script], env=env, capture_output=True, text=True)
    assert (run.returncode == 0) == ok, run.stderr
    args = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    if not ok:
        assert "run" not in args                       # never ran the check without the pack
        return
    assert ("-v" in args and f"{value}:{value}:ro" in args) == mounted
    for name in SOURCES + ("CHANGE_INTEL_ADVISORY_PACK",):
        assert args[args.index(name) - 1] == "-e"      # by name: the value is not on the command line


MODELS = "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b"


@pytest.mark.parametrize("key, model, url, ok, want_model, want_config", [
    ("", "", "", True, "none", None),                                       # no key: rules only
    ("k", "", "", True, MODELS, None),                                      # the measured three
    ("", "ollama:qwen3:8b", "http://host.docker.internal:11434", True, "ollama:qwen3:8b",
     '[ollama]\nurl = "http://host.docker.internal:11434"\n'),
    ("k", "openrouter:my-model", "https://u:t@llm.corp/v1", True, "openrouter:my-model",
     '[openrouter]\nurl = "https://u:t@llm.corp/v1"\n'),
    ("", "ollama:a+ollama:b", "http://gpu:11434", True, "ollama:a+ollama:b", '[ollama]\nurl = "http://gpu:11434"\n'),
    ("", "ollama:a+openrouter:b", "http://gpu:11434", False, None, None),   # one address, two kinds of server
    ("", "qwen3:8b", "http://gpu:11434", False, None, None),               # the kind must be named
    ("", "ollama:x; rm -rf /", "", False, None, None),
    ("", "ollama:x", 'http://a"\n[agent]', False, None, None),             # no TOML injection
    ("", "ollama:x", "file:///etc/passwd", False, None, None),
])
def test_example_assess_step_uses_the_clients_own_model(tmp_path, key, model, url, ok, want_model, want_config):
    """Run the real step with docker as a shell function: the client's model and its address, validated, the config
    outside the uploaded folder."""
    import os
    import shutil
    import subprocess
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    step = next(s for s in load_wf()["jobs"]["decide"]["steps"] if s.get("name") == "Assess the change")
    assert step["env"]["CHANGE_INTEL_MODEL"] == "${{ vars.CHANGE_INTEL_MODEL }}"
    assert step["env"]["CHANGE_INTEL_MODEL_URL"] == "${{ secrets.CHANGE_INTEL_MODEL_URL || vars.CHANGE_INTEL_MODEL_URL }}"
    assert "${{" not in step["run"]
    posix = lambda p: str(p).replace("\\", "/")
    calls = tmp_path / "docker.txt"
    script = 'docker() { printf "%s\n" "$@" >> "$CALLS"; }\n' + step["run"]
    (tmp_path / "ci").mkdir()
    env = {**os.environ, "RUNNER_TEMP": posix(tmp_path), "GITHUB_WORKSPACE": posix(tmp_path), "CALLS": posix(calls),
           "CHANGE_INTEL_IMAGE": "img", "BASE": "b", "OPENROUTER_API_KEY": key, "CHANGE_INTEL_MODEL": model,
           "CHANGE_INTEL_MODEL_URL": url}
    run = subprocess.run([bash, "-c", script], env=env, capture_output=True, text=True)
    assert (run.returncode == 0) == ok, run.stdout + run.stderr
    cfg = tmp_path / "model.toml"
    if not ok:
        assert not calls.exists()
        return
    args = calls.read_text(encoding="utf-8").splitlines()
    assert args[args.index("--model") + 1] == want_model
    assert key not in args or not key                                      # the key goes by name (-e), never by value
    if want_config is None:
        assert "--config" not in args and not cfg.exists()
    else:
        assert args[args.index("--config") + 1] == posix(cfg)
        assert cfg.read_text(encoding="utf-8") == want_config
        assert not list((tmp_path / "ci").iterdir())                        # nothing in the uploaded folder
        import tomllib
        assert tomllib.loads(want_config)                                   # valid TOML


PENTEST_REQUIRED = {"level": "required", "reasons": [{"rule": "authz-logic", "level": "required", "why": "w"}],
                    "hotspots": []}


def test_pentest_advise_never_requires_review():
    a = {**load_fixture("none.json"), "manual_pentest": PENTEST_REQUIRED}
    assert cat_from(GOOD).pentest == "advise"
    assert not decide.decide(cat_from(GOOD), a, []).review_required


def test_pentest_require_signoff_requires_review_when_required():
    cat = cat_from(GOOD.replace('baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\npentest = "require_signoff"'))
    a = {**load_fixture("none.json"), "manual_pentest": PENTEST_REQUIRED}
    d = decide.decide(cat, a, [])
    assert d.review_required and any("penetration test" in r for r in d.review_reasons)
    consider = {**a, "manual_pentest": {**PENTEST_REQUIRED, "level": "consider"}}
    assert not decide.decide(cat, consider, []).review_required


def test_pentest_setting_is_validated():
    cat = cat_from(GOOD.replace('baseline = ["gitleaks"]', 'baseline = ["gitleaks"]\npentest = "always"'))
    assert any("settings.pentest" in e for e in cat.errors)


def test_gate_cli_without_diff_and_all_findings_catalogue_reads_checks(tmp_path, write_json, capsys):
    """Review 12 Dec: with no --diff and no job counting new findings only, the warning check indexed the check rows
    (change-intel-merge / -deps) as catalogue jobs and raised KeyError."""
    clean_results(tmp_path)
    cat = tmp_path / "catalogue.toml"
    cat.write_text(EXAMPLE.read_text(encoding="utf-8").replace('findings = "new"', 'findings = "all"'),
                   encoding="utf-8")
    a = write_json(load_fixture("none.json"))
    needs = ok_needs()
    items = write_checks(tmp_path, needs)
    args = ["--catalogue", str(cat), "--assessment", str(a), "--results", str(tmp_path / "results")]
    for i in items:
        args += ["--check", i]
    rc = client_gate.main(args + ["--needs-json", json.dumps(needs)])
    assert rc in (0, 1)
    assert "every finding counts" not in capsys.readouterr().out


@pytest.mark.parametrize("mode, review, code", [("advise", None, 0), ("require_signoff", None, 1),
                                                ("require_signoff", "success", 0)])
def test_gate_pentest_signoff_on_github(tmp_path, mode, review, code):
    """Plan step 17.4: advise changes no gate result; require_signoff makes a `required` pentest need the review job."""
    clean_results(tmp_path)
    catalogue = GOOD.replace('baseline = ["gitleaks"]', f'baseline = ["gitleaks"]\npentest = "{mode}"')
    needs = ok_needs(**({"human_review": review} if review else {}))
    a = {**load_fixture("none.json"), "manual_pentest": PENTEST_REQUIRED}
    problems, _ = client_gate.evaluate(cat_from(catalogue), a, [], tmp_path / "results", needs)
    assert (1 if problems else 0) == code, problems
    if code:
        assert any("penetration test" in p for p in problems)


def test_a_policy_file_change_requires_review_whatever_the_risk(tmp_path):
    """Astra's review of the 14 Dec simulation: the catalogue, a workflow or CODEOWNERS changed -> an owner approves."""
    cat = cat_from(SEL)
    a = _assessment()
    a["facts"]["flags"] = ["policy.changed"]
    a["facts"]["files"] = {"policy": [".change-intel/catalogue.toml"]}
    d = decide.decide(cat, a, [])
    assert d.review_required and any(".change-intel/catalogue.toml" in r for r in d.review_reasons)
    assert not decide.decide(cat, _assessment(), []).review_required
    # the gate re-derives it: without an approved review job it fails
    results = tmp_path / "r"
    put(results, "gitleaks", "g.sarif", sarif(0))
    needs = {"decide": {"result": "success"}, "gitleaks": {"result": "success"}, "human-review": {"result": "skipped"}}
    problems, _ = client_gate.evaluate(cat, a, [], results, needs)
    assert any("human review required" in p for p in problems)
    needs["human-review"] = {"result": "success"}
    assert client_gate.evaluate(cat, a, [], results, needs)[0] == []


def test_the_gate_says_why_an_approval_is_needed():
    import plain_words as p
    text = p.problem("human review required (risk high is at or above the review level medium; change-intel-deps: pyyaml 5.3.1 (pypi): "
                     "added or changed here, 2 known advisories, reachable) but job human-review is 'missing'", why=True)
    assert "The risk is high." in text and "brings in pyyaml 5.3.1" in text and "Why it is needed" in text
