"""ci/gate.py: the single required check."""

from __future__ import annotations

import json

import pytest

import gate
from conftest import FIXTURES


def results(tmp_path, statuses: dict[str, str]):
    folder = tmp_path / "results"
    for tid, status in statuses.items():
        d = folder / f"change-intel-test-{tid}" / tid
        d.mkdir(parents=True)
        (d / "result.json").write_text(json.dumps({"id": tid, "status": status, "detail": "d"}))
    return folder


BASE_OK = {"sast_semgrep": "passed", "sca_trivy": "passed", "secrets_gitleaks": "not_applicable"}


def run_gate(tmp_path, fixture, statuses, needs, *extra):
    folder = results(tmp_path, statuses)
    return gate.main(["--assessment", str(FIXTURES / fixture), "--results", str(folder),
                      "--needs-json", json.dumps(needs), *extra])


OK_NEEDS = {"assess": {"result": "success"}, "human-review": {"result": "skipped"}}


def test_benign_change_passes(tmp_path):
    assert run_gate(tmp_path, "none.json", BASE_OK, OK_NEEDS) == 0


def test_medium_needs_added_tests(tmp_path, capsys):
    assert run_gate(tmp_path, "medium.json", BASE_OK, OK_NEEDS) == 1
    assert "test sca_osv_scanner: missing" in capsys.readouterr().out


def test_medium_with_tests_passes(tmp_path):
    st = {**BASE_OK, "sca_osv_scanner": "passed", "sca_trivy_all": "passed"}
    assert run_gate(tmp_path, "medium.json", st, OK_NEEDS) == 0


def test_findings_policy(tmp_path):
    st = {**BASE_OK, "sca_osv_scanner": "findings", "sca_trivy_all": "passed"}
    assert run_gate(tmp_path / "a", "medium.json", st, OK_NEEDS) == 1
    assert run_gate(tmp_path / "b", "medium.json", st, OK_NEEDS, "--no-fail-on-findings") == 0


def test_skipped_policy(tmp_path):
    st = {**BASE_OK, "sast_semgrep_framework": "passed", "sast_semgrep_deep": "passed", "dast_zap_baseline": "skipped"}
    needs = {**OK_NEEDS, "human-review": {"result": "success"}}
    assert run_gate(tmp_path / "a", "invalid_model_fallback.json", st, needs) == 1
    assert run_gate(tmp_path / "b", "invalid_model_fallback.json", st, needs, "--allow-skipped") == 0


@pytest.mark.parametrize("review,expected", [("success", 0), ("skipped", 1), ("failure", 1), ("cancelled", 1)])
def test_high_risk_needs_approval(tmp_path, review, expected):
    st = {**BASE_OK, "authz_two_user_tests": "passed", "authn_session_tests": "passed", "sast_semgrep_deep": "passed",
          "dast_zap_baseline": "passed"}
    needs = {"assess": {"result": "success"}, "human-review": {"result": review}}
    assert run_gate(tmp_path, "high.json", st, needs) == expected


def test_approval_does_not_override_failed_tests(tmp_path, capsys):
    st = {**BASE_OK, "authz_two_user_tests": "findings", "authn_session_tests": "passed", "sast_semgrep_deep": "passed",
          "dast_zap_baseline": "passed"}
    needs = {"assess": {"result": "success"}, "human-review": {"result": "success"}}
    assert run_gate(tmp_path, "high.json", st, needs) == 1
    assert "authz_two_user_tests: findings" in capsys.readouterr().out


def test_baseline_error_fails_even_with_no_fail_on_findings(tmp_path):
    st = {**BASE_OK, "sca_trivy": "error"}
    assert run_gate(tmp_path, "none.json", st, OK_NEEDS, "--no-fail-on-findings", "--allow-skipped") == 1


def test_missing_assessment_fails(tmp_path, capsys):
    folder = results(tmp_path, BASE_OK)
    rc = gate.main(["--assessment", str(tmp_path / "missing.json"), "--results", str(folder),
                    "--needs-json", json.dumps({"assess": {"result": "failure"}, "human-review": {"result": "skipped"}})])
    out = capsys.readouterr().out
    assert rc == 1 and "human review required" in out and "job assess finished with 'failure'" in out


def test_risk_lowered_by_model_still_requires_review(tmp_path, capsys):
    st = {**BASE_OK, "authz_two_user_tests": "passed", "authn_session_tests": "passed", "sast_semgrep_deep": "passed",
          "dast_zap_baseline": "passed"}
    rc = run_gate(tmp_path, "bad/risk_below_floor.json", st, OK_NEEDS)
    out = capsys.readouterr().out
    assert rc == 1 and "below the deterministic floor" in out and "human review required" in out


def test_garbage_needs_json(tmp_path):
    folder = results(tmp_path, BASE_OK)
    assert gate.main(["--assessment", str(FIXTURES / "none.json"), "--results", str(folder),
                      "--needs-json", "not json"]) == 0


def test_summary_table(tmp_path, monkeypatch):
    summary = tmp_path / "s.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    run_gate(tmp_path, "none.json", BASE_OK, OK_NEEDS)
    text = summary.read_text(encoding="utf-8")
    assert "| `sca_trivy` | baseline | passed |" in text and "all required checks passed" in text


def test_gate_passes_on_a_non_utf8_console(tmp_path):
    # live suite, 19 Nov: on a Windows console (cp1252) printing the status icons raised UnicodeEncodeError,
    # so a gate where everything passed exited 1
    import subprocess
    import sys
    from pathlib import Path
    folder = results(tmp_path, BASE_OK)
    gate_py = Path(gate.__file__)
    env = {**__import__("os").environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    p = subprocess.run([sys.executable, str(gate_py), "--assessment", str(FIXTURES / "none.json"),
                        "--results", str(folder), "--needs-json", json.dumps(OK_NEEDS)],
                       capture_output=True, env=env)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")[-500:]


# --- merge check and dependency reports (ci/run_merge.py, ci/run_deps.py) ----------------------

def report(tmp_path, name, review, reasons=("x",)):
    p = tmp_path / f"{name}.json"
    p.write_text(json.dumps({"review_required": review, "reasons": list(reasons)}))
    return f"{name}={p}"


M3_NEEDS = {**OK_NEEDS, "merge-check": {"result": "success"}, "dependencies": {"result": "success"}}
M3_FLAGS = ("--require-job", "merge-check", "--require-job", "dependencies")


def test_review_reports_without_findings_pass(tmp_path):
    assert run_gate(tmp_path, "none.json", BASE_OK, M3_NEEDS, *M3_FLAGS, "--review-report",
                    report(tmp_path, "merge", False), "--review-report", report(tmp_path, "deps", False)) == 0


@pytest.mark.parametrize("review,expected", [("skipped", 1), ("failure", 1), ("success", 0)])
def test_merge_finding_requires_the_human_review_job(tmp_path, capsys, review, expected):
    needs = {**M3_NEEDS, "human-review": {"result": review}}
    rc = run_gate(tmp_path, "none.json", BASE_OK, needs, *M3_FLAGS, "--review-report",
                  report(tmp_path, "merge", True, ["base branch now: [high] control_gap: new route"]))
    assert rc == expected
    if expected:
        assert "control_gap" in capsys.readouterr().out


def test_missing_or_invalid_report_fails(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"review_required": "yes"}))
    assert run_gate(tmp_path / "a", "none.json", BASE_OK, M3_NEEDS, "--review-report", f"merge={tmp_path}/nope.json") == 1
    assert run_gate(tmp_path / "b", "none.json", BASE_OK, M3_NEEDS, "--review-report", f"deps={bad}") == 1
    out = capsys.readouterr().out
    assert "merge: no readable report" in out and "deps: invalid report" in out


def test_required_jobs_must_succeed_and_must_run(tmp_path, capsys):
    failed = {**M3_NEEDS, "dependencies": {"result": "failure"}}
    assert run_gate(tmp_path / "a", "none.json", BASE_OK, failed, *M3_FLAGS) == 1
    assert run_gate(tmp_path / "b", "none.json", BASE_OK, OK_NEEDS, *M3_FLAGS) == 1     # not in needs at all
    out = capsys.readouterr().out
    assert "job dependencies finished with 'failure'" in out and "job merge-check is required but did not run" in out
