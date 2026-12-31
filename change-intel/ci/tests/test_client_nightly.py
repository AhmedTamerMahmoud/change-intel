"""ci/client_nightly.py and ci/github/client-nightly-example.yml: the client pipeline's nightly full scan."""

from __future__ import annotations

import hashlib
import json
import tomllib

import pytest
from conftest import CI_DIR

import client_catalogue
import client_nightly

GOOD = """
schema = 1
[settings]
baseline = ["gitleaks"]
findings = "new"
[jobs.gitleaks]
results = "gitleaks.sarif"
[jobs.zap]
format = "exit"
"""


def sarif(n):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}},
                                          "results": [{"ruleId": f"r{i}", "message": {"text": "m"}} for i in range(n)]}]}


def setup(tmp_path, n=0, zap="success"):
    d = tmp_path / "results" / "change-intel-result-gitleaks"
    d.mkdir(parents=True)
    f = d / "gitleaks.sarif"
    f.write_text(json.dumps(sarif(n)), encoding="utf-8")
    needs = {"gitleaks": {"result": "success", "outputs": {"result-sha256": hashlib.sha256(f.read_bytes()).hexdigest()}},
             "zap": {"result": zap}}
    return f, needs


def rows(tmp_path, needs, require=True):
    cat = client_catalogue.parse(tomllib.loads(GOOD))
    return {r[0]: r for r in client_nightly.evaluate(cat, tmp_path / "results", needs, require)}


def test_all_clean_passes(tmp_path):
    _, needs = setup(tmp_path)
    r = rows(tmp_path, needs)
    assert r["gitleaks"][3] == "passed" and r["zap"][3] == "passed"


def test_every_finding_counts_even_with_findings_new(tmp_path):
    _, needs = setup(tmp_path, n=3)
    assert rows(tmp_path, needs)["gitleaks"][3:5] == ("findings", "3")


@pytest.mark.parametrize("state", ["failure", "cancelled", "skipped"])
def test_a_job_that_did_not_pass_fails(tmp_path, state):
    _, needs = setup(tmp_path, zap=state)
    assert not rows(tmp_path, needs)["zap"][5]


def test_a_job_missing_from_needs_fails(tmp_path):
    _, needs = setup(tmp_path)
    del needs["zap"]
    assert rows(tmp_path, needs)["zap"][3] == "missing"


def test_a_replaced_result_is_not_trusted(tmp_path):
    f, needs = setup(tmp_path, n=2)
    f.write_text(json.dumps(sarif(0)), encoding="utf-8")
    assert rows(tmp_path, needs)["gitleaks"][3] == "untrusted result"


def test_a_missing_result_fails(tmp_path):
    f, needs = setup(tmp_path)
    f.unlink()
    assert not rows(tmp_path, needs, require=False)["gitleaks"][5]


def test_cli(tmp_path):
    _, needs = setup(tmp_path, n=1)
    cat = tmp_path / "catalogue.toml"
    cat.write_text(GOOD, encoding="utf-8")
    summary = tmp_path / "summary.md"
    argv = ["--catalogue", str(cat), "--results", str(tmp_path / "results"), "--require-fingerprints",
            "--summary", str(summary)]
    assert client_nightly.main(argv + ["--needs-json", json.dumps(needs)]) == 1
    assert "**1 job needs a look.**" in summary.read_text(encoding="utf-8")
    _, needs = setup(tmp_path / "b")
    argv[3] = str(tmp_path / "b" / "results")
    assert client_nightly.main(argv + ["--needs-json", json.dumps(needs)]) == 0


def located(results):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": results}]}


def setup_file(tmp_path, data):
    d = tmp_path / "results" / "change-intel-result-gitleaks"
    d.mkdir(parents=True)
    f = d / "gitleaks.sarif"
    f.write_text(json.dumps(data), encoding="utf-8")
    return {"gitleaks": {"result": "success", "outputs": {"result-sha256": hashlib.sha256(f.read_bytes()).hexdigest()}},
            "zap": {"result": "success"}}


def summary_text(tmp_path, needs):
    cat = client_catalogue.parse(tomllib.loads(GOOD))
    rows = client_nightly.evaluate(cat, tmp_path / "results", needs, True)
    return client_nightly.render(cat, rows, client_nightly.finding_details(cat, tmp_path / "results", rows))


def test_findings_are_listed_with_rule_and_location(tmp_path):
    needs = setup_file(tmp_path, located([
        {"ruleId": "B307", "level": "warning", "message": {"text": "Use of possibly insecure function eval."},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./nightly_probe.py"},
                                             "region": {"startLine": 5}}}]},
        {"rule": {"id": "generic-api-key"}, "message": {"text": "secret"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "config.py"}}}]},
        {"ruleId": "no-place", "message": {"text": "m"}},
        {"ruleId": "gone", "suppressions": [{"kind": "inSource"}]},          # not counted, not listed
    ]))
    text = summary_text(tmp_path, needs)
    assert "**`gitleaks`**: 3 findings" in text
    assert "- `B307` · warning · nightly\\_probe.py:5 · Use of possibly insecure function eval." in text
    assert "- `generic-api-key` · config.py · secret" in text
    assert "- `no-place` · (no location) · m" in text
    assert "gone" not in text


def test_finding_text_from_the_scanner_is_escaped(tmp_path):
    needs = setup_file(tmp_path, located([
        {"ruleId": "x](https://evil.example) @team", "level": "error",
         "message": {"text": "<img src=x> | [click](https://evil.example) @owner #12"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a|b.py"}, "region": {"startLine": 1}}}]}]))
    text = summary_text(tmp_path, needs)
    item = next(line for line in text.splitlines() if line.startswith("- "))
    assert "<img" not in item and "](https" not in item and "@team" not in item and "@owner" not in item
    assert "a|b" not in item and "#12" not in item


def test_long_lists_are_capped(tmp_path):
    needs = setup_file(tmp_path, sarif(client_nightly.MAX_LISTED + 5))
    text = summary_text(tmp_path, needs)
    assert sum(line.startswith("- `r") for line in text.splitlines()) == client_nightly.MAX_LISTED
    assert "and 5 more" in text


def test_nothing_is_listed_for_a_clean_or_untrusted_result(tmp_path):
    needs = setup_file(tmp_path, sarif(0))
    assert "finding" not in summary_text(tmp_path, needs).split("|---|")[-1]
    f = tmp_path / "results" / "change-intel-result-gitleaks" / "gitleaks.sarif"
    f.write_text(json.dumps(sarif(2)), encoding="utf-8")                  # replaced after the job: not trusted
    text = summary_text(tmp_path, needs)
    assert "result not trusted" in text and "`r0`" not in text


yaml = pytest.importorskip("yaml")


def test_example_workflow_is_wired():
    wf = yaml.safe_load((CI_DIR / "github" / "client-nightly-example.yml").read_text(encoding="utf-8"))
    on = wf.get("on", wf.get(True))
    assert set(on) == {"schedule", "workflow_dispatch"}          # never a pull request
    assert wf["permissions"] == {}
    jobs = wf["jobs"]
    assert jobs["summary"]["needs"] == ["gitleaks", "snyk", "zap"] and jobs["summary"]["if"] == "always()"
    assert "--require-fingerprints" in jobs["summary"]["steps"][-1]["run"]
    assert "@sha256:" in wf["env"]["CHANGE_INTEL_IMAGE"]
    for name, job in jobs.items():
        assert job["permissions"] == {"contents": "read"}, name
        assert "needs" not in job or name == "summary"             # no decide at night: every job runs
