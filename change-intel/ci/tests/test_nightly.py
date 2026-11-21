"""Nightly full scan: ci/github/change-intel-nightly.yml, ci/full_scan_base.py, ci/nightly_summary.py, matrix --all."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

CI = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CI))

import full_scan_base  # noqa: E402
import matrix  # noqa: E402
import nightly_summary  # noqa: E402
from ci_common import load_catalogue  # noqa: E402

WF = yaml.safe_load((CI / "github" / "change-intel-nightly.yml").read_text(encoding="utf-8"))
CALLER = yaml.safe_load((CI / "github" / "example-nightly-caller.yml").read_text(encoding="utf-8"))
RAW = (CI / "github" / "change-intel-nightly.yml").read_text(encoding="utf-8")


def test_workflow_is_hardened():
    assert WF[True] == {"workflow_call": WF[True]["workflow_call"]} and WF["permissions"] == {}
    assert set(CALLER[True]) == {"schedule", "workflow_dispatch"}             # never a pull request
    for name, job in WF["jobs"].items():
        assert job["permissions"] == {"contents": "read"}, name
        for st in job["steps"]:
            if "uses" in st:
                assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", st["uses"]), st["uses"]
                if st["uses"].startswith("actions/checkout@"):
                    assert st["with"]["persist-credentials"] is False
            if "run" in st:
                assert "${{" not in st["run"], (name, st.get("name"))          # values go through env only
    assert "secrets.engine-token" in RAW and "OPENROUTER" not in RAW and "ANTHROPIC" not in RAW


def test_every_catalogue_test_runs_and_the_summary_waits_for_all(capsys):
    assert matrix.main(["--all"]) == 0
    m = json.loads(capsys.readouterr().out.strip().splitlines()[0])
    cat = load_catalogue()
    assert [e["id"] for e in m["include"]] == [t for t, spec in cat.tests.items() if spec.nightly]
    assert "sca_new_packages" not in {e["id"] for e in m["include"]}      # change-only: vets what a PR adds
    assert WF["jobs"]["summary"]["needs"] == ["plan", "scan"] and "cancelled" in WF["jobs"]["summary"]["if"]


def test_full_scan_base_makes_every_file_and_the_whole_history_new(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    env = ["-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    for i, name in enumerate(["a.py", "b.js"]):
        (r / name).write_text(f"x = {i}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(r), *env, "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(r), *env, "commit", "-qm", f"c{i}"], check=True)
    before = (r / "a.py").read_bytes()
    base, head = full_scan_base.make(str(r))
    out = lambda *a: subprocess.run(["git", "-C", str(r), *a], capture_output=True, text=True, check=True).stdout  # noqa: E731
    assert set(out("diff", "--name-only", f"{base}...{head}").split()) == {"a.py", "b.js"}
    assert len(out("log", "--format=%H", f"{base}..{head}").split()) == 3          # both real commits + the scan commit
    assert out("rev-parse", f"{base}^{{tree}}").strip() == full_scan_base.EMPTY_TREE
    assert (r / "a.py").read_bytes() == before and out("rev-parse", "HEAD").strip() == head


def _result(root: Path, tid: str, status: str, rid: str | None = None) -> None:
    d = root / f"change-intel-nightly-{tid}" / tid
    d.mkdir(parents=True)
    (d / "result.json").write_text(json.dumps({"id": rid or tid, "status": status, "detail": "d"}), encoding="utf-8")


def test_summary_fails_on_findings_errors_and_missing_results(tmp_path, capsys):
    cat = load_catalogue()
    ids = [t for t, spec in cat.tests.items() if spec.nightly]
    ok = tmp_path / "ok"
    for t in ids:
        _result(ok, t, "skipped" if t.startswith("dast_") else "passed")
    assert nightly_summary.main(["--results", str(ok)]) == 0
    for bad, why in (("findings", "findings"), ("error", "error")):
        root = tmp_path / bad
        for t in ids:
            _result(root, t, why if t == ids[0] else "passed")
        assert nightly_summary.main(["--results", str(root)]) == 1
    missing = tmp_path / "missing"
    for t in ids[1:]:
        _result(missing, t, "passed")
    assert nightly_summary.main(["--results", str(missing)]) == 1                    # fail closed
    forged = tmp_path / "forged"
    for t in ids:
        _result(forged, t, "passed", rid="other" if t == ids[0] else None)
    assert nightly_summary.main(["--results", str(forged)]) == 1
    assert "need a look" in capsys.readouterr().out


def test_the_copy_this_repository_runs_is_the_template():
    root = CI.parents[1] / ".github" / "workflows"
    if root.is_dir():
        assert (root / "change-intel-nightly.yml").read_text(encoding="utf-8") == RAW
