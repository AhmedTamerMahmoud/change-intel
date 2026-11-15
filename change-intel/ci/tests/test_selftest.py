"""Self-test per language SAST test: plant one vulnerable line in a two-commit repo and check the real tool
reports it, and only it (the old vulnerable line in the base commit must not be reported).

Skipped when the tool is not on PATH. The Semgrep tests fetch rule packs from the registry, so they also
need CHANGE_INTEL_SELFTEST_NET=1 (the CI workflow sets it).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import run_test
from conftest import CI_DIR

SELFTEST = CI_DIR / "selftest"
CASES = {  # test id -> (tool on PATH, needs the network for rule packs)
    "sast_bandit": ("bandit", False),
    "sast_lang_python": ("semgrep", True),
    "sast_lang_javascript": ("semgrep", True),
    "sast_lang_java": ("semgrep", True),
    "sast_lang_go": ("semgrep", True),
    "sast_lang_php": ("semgrep", True),
}
GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True,
                          env={**os.environ, **GIT_ENV})
    return proc.stdout.strip()


def build_repo(test_id: str, repo: Path) -> tuple[str, str]:
    """Commit the case's base files, then its head files; returns (base sha, head sha)."""
    repo.mkdir()
    git(repo, "init", "-q")
    shas = []
    for side in ("base", "head"):
        src = SELFTEST / test_id / side
        for f in src.rglob("*"):
            if f.is_file():
                dest = repo / f.relative_to(src)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, dest)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", side)
        shas.append(git(repo, "rev-parse", "HEAD"))
    return shas[0], shas[1]


def marked_lines(path: Path, marker: str) -> set[int]:
    return {i for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if marker in line}


def sarif_hits(reports: Path) -> list[tuple[str, int]]:
    hits = []
    for p in reports.rglob("*.sarif"):
        for run in json.loads(p.read_text(encoding="utf-8")).get("runs", []):
            for res in run.get("results", []):
                for loc in res.get("locations", []):
                    phys = loc["physicalLocation"]
                    hits.append((phys["artifactLocation"]["uri"], phys["region"]["startLine"]))
    return hits


def test_every_case_has_both_sides_and_a_catalogue_test(catalogue):
    for tid in CASES:
        assert tid in catalogue.tests
        assert any((SELFTEST / tid / "base").rglob("*.*")) and any((SELFTEST / tid / "head").rglob("*.*")), tid
    on_disk = {p.name for p in SELFTEST.iterdir() if p.is_dir()}
    assert on_disk == set(CASES), "every selftest folder needs a case here and vice versa"


def test_every_language_sast_test_has_a_selftest(catalogue):
    langs = {t.id for t in catalogue.tests.values() if any(f.startswith("lang:") for f in t.raw.get("triggers", []))}
    assert langs == set(CASES)


@pytest.mark.parametrize("test_id", sorted(CASES))
def test_planted_line_is_found_and_old_line_is_not(test_id, tmp_path, monkeypatch):
    tool, needs_net = CASES[test_id]
    if shutil.which(tool) is None:
        pytest.skip(f"{tool} is not on PATH")
    if test_id == "sast_bandit" and shutil.which("uv") is None:
        pytest.skip("uv is not on PATH")
    if needs_net and os.environ.get("CHANGE_INTEL_SELFTEST_NET") != "1":
        pytest.skip("set CHANGE_INTEL_SELFTEST_NET=1 to fetch Semgrep registry packs")

    monkeypatch.setenv("PYTHONUTF8", "1")  # Semgrep writes SARIF with the console encoding on Windows
    repo = tmp_path / "repo"
    base, head = build_repo(test_id, repo)
    reports = tmp_path / "reports" / test_id
    rc = run_test.main([test_id, "--target", str(repo), "--reports", str(reports), "--base", base, "--head", head,
                        "--timeout", "600"])
    result = json.loads((reports / "result.json").read_text(encoding="utf-8"))
    assert result["status"] == "findings", result
    assert rc == 1

    changed = next((SELFTEST / test_id / "head").rglob("*.*")).name
    path = repo / changed
    planted, old = marked_lines(path, "PLANTED"), marked_lines(path, "old vulnerable line")
    assert planted and old
    hits = [(u, n) for u, n in sarif_hits(reports) if u.replace("\\", "/").endswith(changed)]
    assert any(n in planted for _, n in hits), f"planted line not reported: {hits}"
    assert not any(n in old for _, n in hits), f"old line reported: {hits}"
