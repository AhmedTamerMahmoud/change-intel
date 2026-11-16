"""Self-test per change-scoped test: plant one problem in a two-commit repo and check the real tool reports it.

Two kinds of case:
* line cases (per-language SAST): the tool must report the planted line in the head commit, and not the old
  vulnerable line that was already in the base commit (findings are scoped to the change);
* rule cases (containers and IaC, phase 3): these tools scan whole files and report on a resource, not on one
  line, and real manifests always have some findings (Checkov flags a dozen things on any minimal Pod). So the
  head commit must report the planted rule and the base commit must not.

Skipped when a tool is not on PATH. Cases that fetch rule packs, vulnerability databases or base images also
need CHANGE_INTEL_SELFTEST_NET=1, and the image case needs a running Docker daemon (the Linux CI job has both).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import run_test
from conftest import CI_DIR

SELFTEST = CI_DIR / "selftest"
LINE_CASES = {  # test id -> (tool on PATH, needs the network for rule packs)
    "sast_bandit": ("bandit", False),
    "sast_lang_python": ("semgrep", True),
    "sast_lang_javascript": ("semgrep", True),
    "sast_lang_java": ("semgrep", True),
    "sast_lang_go": ("semgrep", True),
    "sast_lang_php": ("semgrep", True),
}
RULE_CASES = {  # test id -> (tools on PATH, needs the network, needs Docker, SARIF ruleId of the planted problem)
    "container_trivy_hadolint": (["hadolint"], False, False, "DL3002"),       # last USER is root
    "container_trivy_image": (["trivy", "docker"], True, True, "github-pat"),  # token baked into a layer
    "iac_checkov": (["checkov"], False, False, "CKV_K8S_16"),                 # privileged container
    "iac_trivy_config": (["trivy"], True, False, "KSV-0017"),                 # privileged container
    "iac_kube_linter": (["kube-linter"], False, False, "privileged-container"),
}
CASES = {**LINE_CASES, **RULE_CASES}
CONTAINER_IAC_FACTS = {"dockerfile", "iac", "iac.kubernetes", "iac.helm"}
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


def sarif_results(reports: Path) -> list[dict]:
    return [res for p in reports.rglob("*.sarif")
            for run in json.loads(p.read_text(encoding="utf-8")).get("runs", []) for res in run.get("results", [])]


def sarif_hits(reports: Path) -> list[tuple[str, int]]:
    hits = []
    for res in sarif_results(reports):
        for loc in res.get("locations", []):
            phys = loc["physicalLocation"]
            hits.append((phys["artifactLocation"]["uri"], phys["region"]["startLine"]))
    return hits


def rule_ids(reports: Path) -> set[str]:
    return {res.get("ruleId", "") for res in sarif_results(reports)}


def docker_running() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def test_every_case_has_both_sides_and_a_catalogue_test(catalogue):
    for tid in CASES:
        assert tid in catalogue.tests
        assert any((SELFTEST / tid / "base").rglob("*")) and any((SELFTEST / tid / "head").rglob("*")), tid
    on_disk = {p.name for p in SELFTEST.iterdir() if p.is_dir()}
    assert on_disk == set(CASES), "every selftest folder needs a case here and vice versa"


def test_every_language_sast_test_has_a_selftest(catalogue):
    langs = {t.id for t in catalogue.tests.values() if any(f.startswith("lang:") for f in t.raw.get("triggers", []))}
    assert langs == set(LINE_CASES)


def test_every_container_and_iac_test_has_a_selftest(catalogue):
    tests = {t.id for t in catalogue.tests.values() if CONTAINER_IAC_FACTS & set(t.raw.get("triggers", []))}
    assert tests == set(RULE_CASES)


def test_rule_case_heads_mark_the_planted_line():
    for tid in RULE_CASES:
        heads = [f for f in (SELFTEST / tid / "head").rglob("*") if f.is_file()]
        assert any(marked_lines(f, "PLANTED") for f in heads), tid
        bases = [f for f in (SELFTEST / tid / "base").rglob("*") if f.is_file()]
        assert not any(marked_lines(f, "PLANTED") for f in bases), tid


def test_image_selftest_keeps_its_token_out_of_the_repository():
    """The planted token is assembled at build time; the repository must never hold it as one string."""
    for f in (SELFTEST / "container_trivy_image").rglob("*"):
        if f.is_file():
            assert not re.search(r"ghp_[0-9A-Za-z]{36}", f.read_text(encoding="utf-8")), f


@pytest.mark.parametrize("test_id", sorted(LINE_CASES))
def test_planted_line_is_found_and_old_line_is_not(test_id, tmp_path, monkeypatch):
    tool, needs_net = LINE_CASES[test_id]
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


@pytest.mark.parametrize("test_id", sorted(RULE_CASES))
def test_planted_rule_is_reported_on_head_only(test_id, tmp_path, monkeypatch):
    tools, needs_net, needs_docker, rule = RULE_CASES[test_id]
    for tool in tools:
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} is not on PATH")
    if needs_net and os.environ.get("CHANGE_INTEL_SELFTEST_NET") != "1":
        pytest.skip("set CHANGE_INTEL_SELFTEST_NET=1 to download vulnerability data, checks and base images")
    if needs_docker and not docker_running():
        pytest.skip("needs a running Docker daemon")

    monkeypatch.setenv("PYTHONUTF8", "1")
    repo = tmp_path / "repo"
    base, head = build_repo(test_id, repo)
    rules = {}
    for side, sha in (("base", base), ("head", head)):
        git(repo, "checkout", "-q", sha)
        reports = tmp_path / "reports" / side
        # The head run gets the refs, so the image test also exercises scope = "changed".
        refs = ["--base", base, "--head", head] if side == "head" else []
        rc = run_test.main([test_id, "--target", str(repo), "--reports", str(reports), *refs, "--timeout", "900"])
        result = json.loads((reports / "result.json").read_text(encoding="utf-8"))
        assert result["status"] in ("passed", "findings"), (side, result)
        if side == "head":
            assert result["status"] == "findings" and rc == 1, result
        rules[side] = rule_ids(reports)
    assert rule in rules["head"], f"{rule} not reported on the head commit: {sorted(rules['head'])}"
    assert rule not in rules["base"], f"{rule} already reported on the base commit"
