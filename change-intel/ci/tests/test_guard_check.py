"""ci/guard_check.py: fails whenever a baseline test is missing."""

from __future__ import annotations

import json

import pytest

import guard_check
from conftest import FIXTURES, load_fixture

GOOD = ["none.json", "low.json", "medium.json", "high.json", "invalid_model_fallback.json", "hostile_text.json"]


@pytest.mark.parametrize("name", GOOD)
def test_good_assessments_pass(name):
    assert guard_check.main(["--assessment", str(FIXTURES / name)]) == 0


@pytest.mark.parametrize("name,message", [
    ("missing_baseline.json", "secrets_gitleaks' is missing from tests.baseline"),
    ("risk_below_floor.json", "below the deterministic floor"),
    ("high_without_review.json", "human_review must be true"),
    ("not_json.json", "not valid JSON"),
    ("wrong_schema.json", "invalid risk_level"),
])
def test_bad_assessments_fail(name, message, capsys):
    assert guard_check.main(["--assessment", str(FIXTURES / "bad" / name)]) == 1
    assert message in capsys.readouterr().out


def test_missing_assessment_file_fails(tmp_path, capsys):
    assert guard_check.main(["--assessment", str(tmp_path / "none.json")]) == 1
    assert "cannot read" in capsys.readouterr().out


def test_matrix_union_must_contain_baseline(tmp_path, capsys):
    full = {"include": [{"id": i} for i in ["sast_semgrep", "sca_trivy", "secrets_gitleaks", "x"]]}
    assert guard_check.main(["--matrix", json.dumps(full)]) == 0
    part1 = {"include": [{"id": "sast_semgrep"}, {"id": "sca_trivy"}]}
    part2 = tmp_path / "m.json"
    part2.write_text(json.dumps({"include": [{"id": "secrets_gitleaks"}]}), encoding="utf-8")
    assert guard_check.main(["--matrix", json.dumps(part1), "--matrix", str(part2)]) == 0
    assert guard_check.main(["--matrix", json.dumps(part1)]) == 1
    assert "'secrets_gitleaks' is not scheduled" in capsys.readouterr().out


def test_unreadable_matrix(capsys):
    assert guard_check.main(["--matrix", "{not json"]) == 1
    assert "unreadable" in capsys.readouterr().out


def _result(folder, tid, status):
    d = folder / f"change-intel-test-{tid}" / tid
    d.mkdir(parents=True)
    (d / "result.json").write_text(json.dumps({"id": tid, "status": status, "detail": "x"}), encoding="utf-8")


def test_results_must_show_every_baseline_ran(tmp_path, capsys):
    _result(tmp_path, "sast_semgrep", "passed")
    _result(tmp_path, "sca_trivy", "findings")
    assert guard_check.main(["--results", str(tmp_path)]) == 1
    assert "'secrets_gitleaks' produced no result" in capsys.readouterr().out
    _result(tmp_path, "secrets_gitleaks", "not_applicable")
    assert guard_check.main(["--results", str(tmp_path)]) == 0


@pytest.mark.parametrize("status", ["error", "skipped", "weird"])
def test_baseline_that_did_not_complete_fails(tmp_path, status, capsys):
    for tid in ["sast_semgrep", "sca_trivy"]:
        _result(tmp_path, tid, "passed")
    _result(tmp_path, "secrets_gitleaks", status)
    assert guard_check.main(["--results", str(tmp_path)]) == 1
    assert "did not complete" in capsys.readouterr().out


def test_step_summary_written(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    guard_check.main(["--assessment", str(FIXTURES / "bad" / "missing_baseline.json")])
    assert ":x:" in summary.read_text(encoding="utf-8")


def test_check_assessment_directly(catalogue):
    a = load_fixture("medium.json")
    assert guard_check.check_assessment(catalogue, a) == []
    a["tests"] = "garbage"
    assert len(guard_check.check_assessment(catalogue, a)) == 3


def test_a_result_json_elsewhere_cannot_stand_in_for_a_test(tmp_path):
    """Code from the PR runs in the added-test jobs and their whole reports/ folder is uploaded (review, 20 Nov):
    a forged result.json for another test, or one at another place, must not count."""
    from guard_check import read_results
    _result(tmp_path, "secrets_gitleaks", "error")
    forged = tmp_path / "change-intel-test-sca_new_packages" / "zz"
    forged.mkdir(parents=True)
    (forged / "result.json").write_text(json.dumps({"id": "secrets_gitleaks", "status": "passed"}), encoding="utf-8")
    inside = tmp_path / "change-intel-test-sca_new_packages" / "sca_new_packages"
    inside.mkdir(parents=True)
    (inside / "result.json").write_text(json.dumps({"id": "secrets_gitleaks", "status": "passed"}), encoding="utf-8")
    r = read_results(tmp_path)
    assert r["secrets_gitleaks"]["status"] == "error" and "sca_new_packages" not in r


def test_two_results_for_one_test_fail_closed(tmp_path):
    from guard_check import read_results
    _result(tmp_path, "sast_semgrep", "passed")
    d = tmp_path / "sast_semgrep"
    d.mkdir()
    (d / "result.json").write_text(json.dumps({"id": "sast_semgrep", "status": "passed"}), encoding="utf-8")
    assert read_results(tmp_path)["sast_semgrep"]["status"] == "error"
