"""Measured test durations (plan step 5.1): ci/measure/build_sample.py and durations.py, offline."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

CI = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CI / "measure"))

import build_sample  # noqa: E402
import durations  # noqa: E402


def test_sample_has_every_selftest_case_and_two_commits(tmp_path):
    base, head = build_sample.build(tmp_path / "s")
    changed = subprocess.run(["git", "-C", str(tmp_path / "s"), "diff", "--name-only", base, head],
                             capture_output=True, text=True, check=True).stdout.split()
    cases = {p.name for p in (CI / "selftest").iterdir() if p.is_dir()}
    assert cases <= {c.split("/")[0] for c in changed}                    # each case changes between the commits
    assert {".github/workflows/ci.yml", "infra/main.tf", "requirements.txt", "package.json"} <= set(changed)


def test_only_real_scans_count_and_the_median_is_of_the_whole_job():
    s = [{"repo": "o/r", "test": "a", "status": st, "job_seconds": sec, "run_seconds": sec / 2, "date": "2026-11-19"}
         for st, sec in [("passed", 60), ("findings", 120), ("findings", 180), ("error", 5), ("not_applicable", 3),
                         ("unknown", 1)]]
    med = durations.medians(s)
    assert med["a"]["runs"] == 3 and med["a"]["minutes"] == 2.0 and med["a"]["scan_minutes"] == 1.0
    out = tomllib.loads(durations.render(med))
    assert out["tests"]["a"]["minutes"] == 2.0 and out["tests"]["a"]["source"] == "o/r"


def test_status_is_read_from_the_result_line_in_the_log():
    log = ('2026-11-19T16:41:07.1Z {"id": "sca_new_packages", "tool": "x", "status": "findings", "detail": "1"}\n'
           '2026-11-19T16:41:07.2Z {"id": "other", "status": "passed"}\n')
    hits = [(m.group(2)) for m in durations.RESULT_LINE.finditer(log)]
    assert hits == ["findings", "passed"]


def test_the_engine_and_the_benchmark_prefer_measured_minutes(tmp_path):
    root = CI.parent
    sys.path.insert(0, str(root / "src"))
    from change_intel.policy import load_catalogue
    (tmp_path / "tests.toml").write_text((root / "policy" / "tests.toml").read_text(encoding="utf-8"), encoding="utf-8")
    est = load_catalogue(tmp_path / "tests.toml")
    (tmp_path / "measured_minutes.toml").write_text("[tests.sast_semgrep]\nminutes = 0.3\n", encoding="utf-8")
    cat = load_catalogue(tmp_path / "tests.toml")
    assert cat.measured() == ["sast_semgrep"] and cat.minutes(["sast_semgrep"]) == 0.3
    assert est.minutes(["sast_semgrep"]) == est.tests["sast_semgrep"].est_minutes      # no file: the estimate
    (tmp_path / "measured_minutes.toml").write_text("not toml [", encoding="utf-8")
    assert load_catalogue(tmp_path / "tests.toml").measured() == []                     # broken file: estimates
