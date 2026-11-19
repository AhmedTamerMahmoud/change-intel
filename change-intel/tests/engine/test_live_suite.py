"""The live suite (live_suite/) must keep working: its free parts run here, offline, with no model."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SUITE = Path(__file__).resolve().parents[2] / "live_suite"


@pytest.fixture(scope="module")
def suite():
    sys.path.insert(0, str(SUITE))
    spec = importlib.util.spec_from_file_location("live_suite_run", SUITE / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    yield mod
    sys.path.remove(str(SUITE))


DIFF = ("diff --git a/a.py b/b.py\nsimilarity index 80%\nrename from a.py\nrename to b.py\n"
        "index 1111111..2222222 100644\n--- a/a.py\n+++ b/b.py\n@@ -1,3 +1,4 @@\n x = 1\n-y = 2\n+y = 3\n+z = 4\n w\n"
        "diff --git a/new.py b/new.py\nnew file mode 100644\n--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+print(1)\n"
        "\\ No newline at end of file\n")


def test_reverse_diff_round_trip_and_sides(suite):
    rev = suite.reverse_diff(DIFF)
    assert suite.reverse_diff(rev) == DIFF
    assert "rename from b.py\nrename to a.py" in rev and "deleted file mode 100644" in rev
    assert "@@ -1,4 +1,3 @@\n x = 1\n+y = 2\n-y = 3\n-z = 4\n w" in rev
    assert "--- a/new.py\n+++ /dev/null" in rev


def test_m3_planted_pairs_offline(tmp_path, monkeypatch):
    """The M3 suite's merge pairs need no network and no model: a bug pair, a clean pair, the tests-only pair."""
    sys.path.insert(0, str(SUITE))
    try:
        spec = importlib.util.spec_from_file_location("live_suite_m3", SUITE / "m3.py")
        m3 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m3)
        monkeypatch.setattr(m3, "HERE", tmp_path)
        code = m3.main(["--model", "none", "--part", "pairs", "--only", "MP01*,MP08*,MP15*,MN01*,MN05*"])
    finally:
        sys.path.remove(str(SUITE))
    res = json.loads(next((tmp_path / "results").glob("*.json")).read_text(encoding="utf-8"))
    by_id = {r["id"]: r for r in res["pairs"]}
    assert code == 0 and len(by_id) == 5
    assert by_id["MP01-login-rollout-vs-new-route"]["kinds"] == ["control_gap"]
    assert by_id["MP15-return-shape-changed-tests"]["kinds"] == ["tests_fail_after_merge"]
    assert by_id["MN01-unrelated"]["kinds"] == [] and by_id["MN05-compatible-new-param"]["kinds"] == []


def test_free_parts_pass(suite, tmp_path, monkeypatch):
    monkeypatch.setattr(suite, "HERE", tmp_path)            # results go to tmp, not the repo
    code = suite.main(["--model", "none", "--part", "faults", "--offline"])
    assert code == 0
    code = suite.main(["--model", "none", "--part", "edge", "--offline",
                       "--only", "E01*,E05*,E07*,E08b*,E13*,E21*,E27*,E29*"])
    res = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((tmp_path / "results").glob("*.json"))]
    failed = [(r["id"], c) for d in res for part in ("edge", "faults") for r in d[part]
              for c in r["checks"] if c["level"] == "MUST" and not c["ok"]]
    assert code == 0 and not failed, failed
