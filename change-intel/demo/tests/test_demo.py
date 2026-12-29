"""The end-to-end demo: patches apply, expected assessments drive the right tests, repo setup works."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parents[1]
PROJECT = DEMO.parent
sys.path.insert(0, str(PROJECT / "ci"))
sys.path.insert(0, str(DEMO))

import guard_check  # noqa: E402
import matrix  # noqa: E402
from ci_common import load_assessment, load_catalogue, select_tests  # noqa: E402

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
PATCHES = sorted((DEMO / "patches").glob("*.patch"))


def test_five_patches():
    assert [p.stem for p in PATCHES] == ["01-benign", "02-dependency-bump", "03-authz-removal",
                                         "04-dockerfile-change", "05-new-endpoint"]


def changed_files(patch: Path) -> list[str]:
    return [line[len("+++ b/"):] for line in patch.read_text(encoding="utf-8").splitlines() if line.startswith("+++ b/")]


def test_patch_contents():
    assert changed_files(PATCHES[0]) == ["templates/index.html"]
    assert changed_files(PATCHES[1]) == ["requirements.txt"]
    assert changed_files(PATCHES[2]) == ["app.py"]
    p3 = PATCHES[2].read_text(encoding="utf-8")
    assert "-@login_required" in p3 and '-    if note["owner_id"] != g.user_id:' in p3
    p2 = PATCHES[1].read_text(encoding="utf-8")
    assert "+pyjwt==" in p2 and "+flask==" in p2
    assert changed_files(PATCHES[3]) == ["Dockerfile"]
    p4 = PATCHES[3].read_text(encoding="utf-8")
    assert "-USER 10001" in p4 and "+FROM python:3.12\n" in p4
    assert changed_files(PATCHES[4]) == ["app.py", "openapi.yaml"]
    p5 = PATCHES[4].read_text(encoding="utf-8")
    assert '+@app.get("/api/notes/search")' in p5 and "+  /api/notes/search:" in p5


EXPECTED = {
    "01-benign": ("none", [], False),
    "02-dependency-bump": ("medium", ["sca_osv_scanner", "sca_trivy_all"], False),
    "03-authz-removal": ("high", ["authz_two_user_tests", "authn_session_tests", "sast_semgrep_deep",
                          "dast_zap_baseline"], True),
    "04-dockerfile-change": ("medium", ["iac_trivy_config", "container_trivy_hadolint", "container_trivy_image"],
                             False),
    "05-new-endpoint": ("low", ["sast_semgrep_deep", "dast_zap_baseline", "dast_zap_api", "sast_lang_python",
                                "sast_bandit"], False),
}


def test_new_endpoint_triggers_the_dast_scans():
    """Phase 4 done-when: a demo routes change triggers the right scan. The route and OpenAPI facts alone (no
    category or risk) select the ZAP baseline and the ZAP API scan; the full active scan stays reserved for high
    risk."""
    a = json.loads((DEMO / "expected" / "05-new-endpoint.json").read_text(encoding="utf-8"))
    assert {"routes", "openapi"} <= set(a["facts"]["flags"])
    sel = select_tests(load_catalogue(), {"facts": a["facts"]})
    assert {"dast_zap_baseline", "dast_zap_api"} <= set(sel.added)
    assert "dast_zap_full" not in sel.added


def test_dockerfile_change_triggers_the_image_scan():
    """Phase 3 done-when: a demo Dockerfile change triggers the image scan, from the change facts alone (no
    category or risk needed), so the rules-only engine and every model selects it too."""
    a = json.loads((DEMO / "expected" / "04-dockerfile-change.json").read_text(encoding="utf-8"))
    assert {"dockerfile", "dockerfile.base_image"} <= set(a["facts"]["flags"])
    sel = select_tests(load_catalogue(), {"facts": a["facts"]})
    assert "container_trivy_image" in sel.added and sel.reasons["container_trivy_image"] == "trigger: dockerfile"


@pytest.mark.parametrize("name", EXPECTED)
def test_expected_assessments(name):
    path = DEMO / "expected" / f"{name}.json"
    a, problems = load_assessment(path)
    assert problems == []
    assert guard_check.main(["--assessment", str(path)]) == 0
    risk, added, review = EXPECTED[name]
    sel = select_tests(load_catalogue(), a)
    assert (sel.risk, sel.added, a["human_review"]) == (risk, added, review)


@needs_git
def test_setup_demo_repo(tmp_path):
    import setup_demo_repo
    dest = tmp_path / "demo-repo"
    branches = setup_demo_repo.build(dest, "owner/engine", "v1", "http://127.0.0.1:5000")
    assert branches == ["demo/01-benign", "demo/02-dependency-bump", "demo/03-authz-removal",
                        "demo/04-dockerfile-change", "demo/05-new-endpoint"]
    caller = (dest / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "engine-repository: owner/engine" in caller and "engine-ref: v1" in caller
    assert (dest / ".github" / "workflows" / "change-intel.yml").is_file()
    assert (dest / ".change-intel" / "authz.toml").is_file()
    log = subprocess.run(["git", "log", "--format=%s", "demo/03-authz-removal"], cwd=dest, capture_output=True,
                         text=True, check=True).stdout.splitlines()
    assert log == ["Simplify note deletion", "Notes demo app with change-intel CI"]
    diff = subprocess.run(["git", "diff", "main", "demo/03-authz-removal"], cwd=dest, capture_output=True,
                          text=True, check=True).stdout
    assert "-@login_required" in diff
    if shutil.which("actionlint"):
        proc = subprocess.run(["actionlint", "-no-color"], cwd=dest, capture_output=True, text=True)
        assert proc.returncode == 0, proc.stdout
    with pytest.raises(SystemExit):
        setup_demo_repo.build(dest, "owner/engine", "v1", "http://x")  # not empty


@needs_git
def test_setup_demo_repo_vendored_engine_and_m3(tmp_path):
    """--vendor-engine: the engine runs from this repo's PR base commit (no token); --m3: the two new checks."""
    import setup_demo_repo
    dest = tmp_path / "demo-m3"
    branches = setup_demo_repo.build(dest, "ignored/when-vendored", "", "http://127.0.0.1:5000", vendor=True, m3=True)
    assert branches[5:] == ["demo/06-yaml-import", "demo/07-duplicate-note", "demo/08-csrf-rollout"]
    caller = (dest / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert 'engine-repository: ""' in caller and 'engine-ref: ""' in caller and "engine-path: change-intel" in caller
    wf = dest / ".github" / "workflows"
    for name in ("change-intel.yml", "change-intel-depfix.yml", "change-intel-nightly.yml"):
        assert (wf / name).read_bytes() == (setup_demo_repo.PROJECT / "ci" / "github" / name).read_bytes().replace(
            b"\r\n", b"\n"), name
    depfix = (wf / "security-depfix.yml").read_text(encoding="utf-8")
    assert 'engine-repository: ""' in depfix and 'engine-ref: ""' in depfix and "pytest" in depfix
    nightly = (wf / "security-nightly.yml").read_text(encoding="utf-8")
    assert f'app-start: "{setup_demo_repo.APP_START}"' in nightly and 'app-url: "http://127.0.0.1:5000"' in nightly
    assert (dest / "tests" / "test_app.py").is_file()                  # the dependency fixes run the app's tests
    eng = dest / "change-intel"
    for f in ("pyproject.toml", "uv.lock", "src/change_intel/engine.py", "policy/tests.toml", "ci/run_merge.py",
              "ci/run_deps.py", "ci/gate.py", "rules/check.py"):
        assert (eng / f).is_file(), f
    tracked = subprocess.run(["git", "ls-files"], cwd=dest, capture_output=True, text=True, check=True).stdout.split()
    assert not [t for t in tracked if t.startswith(("change-intel/ci/tests/", "change-intel/ci/fixtures/",
                                                    "change-intel/ci/selftest/", "change-intel/ci/measure/"))]
    assert not [t for t in tracked if "__pycache__" in t or t.endswith((".pyc", ".db")) or "/.env" in t]
    # LF only, as the engine repository stores them (a Windows checkout has CRLF in its working tree)
    crlf = [t for t in tracked if t.startswith(("change-intel/", ".github/")) or t in ("README.md", ".gitignore")
            if b"\r\n" in subprocess.run(["git", "show", f"HEAD:{t}"], cwd=dest, capture_output=True,
                                         check=True).stdout]
    assert crlf == []
    sample = tmp_path / "crlf"
    sample.mkdir()
    (sample / "a.py").write_bytes(b"x = 1\r\ny = 2\r\n")
    (sample / "b.bin").write_bytes(b"\0\r\n")
    setup_demo_repo.to_lf(sample)
    assert (sample / "a.py").read_bytes() == b"x = 1\ny = 2\n" and (sample / "b.bin").read_bytes() == b"\0\r\n"
    # 07 and 08 merge without a git conflict (the merge check's finding on them: tests/engine/test_merge_check.py)
    merge = subprocess.run(["git", "merge-tree", "--write-tree", "demo/08-csrf-rollout", "demo/07-duplicate-note"],
                           cwd=dest, capture_output=True, text=True)
    assert merge.returncode == 0, merge.stdout
    diff = subprocess.run(["git", "diff", "main", "demo/06-yaml-import"], cwd=dest, capture_output=True,
                          text=True, check=True).stdout
    assert "+pyyaml==5.3.1" in diff and "Loader=yaml.FullLoader" in diff
    # --refresh: nothing to do on a fresh copy; a stale engine copy or workflow is replaced in one commit
    assert setup_demo_repo.refresh(dest, "http://127.0.0.1:5000") is False
    (eng / "ci" / "gate.py").write_text("stale", encoding="utf-8")
    (dest / ".github" / "workflows" / "change-intel.yml").write_text("stale", encoding="utf-8")
    setup_demo_repo.git(dest, "rm", "-q", "-r", "tests", ".github/workflows/security-nightly.yml",
                        ".github/workflows/change-intel-nightly.yml")       # a demo repo from before 21 Nov
    setup_demo_repo.git(dest, "commit", "-qam", "an older engine copy")
    assert setup_demo_repo.refresh(dest, "http://127.0.0.1:5000") is True
    assert (wf / "security-nightly.yml").is_file() and (dest / "tests" / "test_app.py").is_file()
    assert (eng / "ci" / "gate.py").read_text(encoding="utf-8") != "stale"
    log = subprocess.run(["git", "log", "-1", "--format=%s"], cwd=dest, capture_output=True, text=True,
                         check=True).stdout.strip()
    assert log == "Update the change-intel engine and workflows"
    assert subprocess.run(["git", "status", "--porcelain"], cwd=dest, capture_output=True, text=True,
                          check=True).stdout == ""
    with pytest.raises(SystemExit):
        setup_demo_repo.refresh(tmp_path, "http://x")                  # not a vendored demo repo


@needs_git
def test_setup_demo_repo_engine_image(tmp_path):
    """--engine-image: same app, PRs and workflows as --vendor-engine, the engine from a digest-pinned image."""
    import setup_demo_repo
    image = "ghcr.io/owner/change-intel@sha256:" + "a" * 64
    dest = tmp_path / "demo-image"
    branches = setup_demo_repo.build(dest, "ignored/with-image", "", "http://127.0.0.1:5000", m3=True, image=image)
    assert len(branches) == 8 and branches[-1] == "demo/08-csrf-rollout"
    caller = (dest / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert f"\n      engine-image: {image}\n" in caller and "# engine-image" not in caller
    assert 'engine-repository: ""' in caller and 'engine-ref: ""' in caller
    tracked = subprocess.run(["git", "ls-files"], cwd=dest, capture_output=True, text=True, check=True).stdout.split()
    assert not [t for t in tracked if t.startswith("change-intel/")], "no engine copy"
    assert "engine-image" in (dest / "README.md").read_text(encoding="utf-8")
    for bad, kw in (("ghcr.io/owner/change-intel:latest", {}), (image, {"vendor": True})):
        with pytest.raises(SystemExit):
            setup_demo_repo.build(tmp_path / ("x" + str(len(kw))), "o/r", "", "http://x", image=bad, **kw)


@needs_git
def test_setup_demo_repo_client(tmp_path, capsys):
    """--client: the client's own jobs with change-intel as decision maker; catalogue and workflow agree."""
    import tomllib

    import setup_demo_repo
    import yaml
    sys.path.insert(0, str(setup_demo_repo.PROJECT / "ci"))
    import client_catalogue

    image = "ghcr.io/owner/change-intel@sha256:" + "b" * 64
    dest = tmp_path / "client-demo"
    assert setup_demo_repo.main([str(dest), "--client", "--engine-image", image]) == 0
    assert "--public" in capsys.readouterr().out
    git = lambda *a: subprocess.run(["git", *a], cwd=dest, capture_output=True, text=True, check=True).stdout  # noqa: E731
    assert git("branch", "--format=%(refname:short)").split() == [
        "demo/01-benign", "demo/03-authz-removal", "demo/05-new-endpoint", "demo/06-yaml-import", "main"]
    tracked = git("ls-files").split()
    assert {".github/workflows/security.yml", ".change-intel/catalogue.toml", "README.md", "app.py"} <= set(tracked)
    assert not [t for t in tracked if t.startswith("change-intel/")], "no engine copy"
    for t in tracked:
        assert b"\r\n" not in (dest / t).read_bytes(), t

    cat = client_catalogue.load(str(dest / ".change-intel" / "catalogue.toml"))
    assert not cat.errors and cat.baseline == ["tests", "gitleaks"]
    wf_text = (dest / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "OWNER" not in wf_text and "replace with the client's own scan step" not in wf_text
    wf = yaml.safe_load(wf_text)
    assert wf["env"]["CHANGE_INTEL_IMAGE"] == image
    jobs = wf["jobs"]
    assert set(jobs) == {"decide", "change-intel-merge", "change-intel-deps", "review-marker", "human-review",
                         "gate", "change-intel-comment", "change-intel-comment-final", *cat.jobs}
    assert jobs["gate"]["needs"] == ["decide", "change-intel-merge", "change-intel-deps", *cat.jobs, "human-review"]
    assert jobs["change-intel-comment-final"]["needs"] == jobs["gate"]["needs"] + ["gate", "change-intel-comment"]
    for jid, job in cat.jobs.items():
        j = jobs[job.job]
        assert j["needs"] == "decide" and j["permissions"] == {"contents": "read"}
        if jid not in cat.baseline:
            assert f"""contains(needs.decide.outputs.run, '"{jid}"')""" in j["if"]
        steps = j["steps"]
        assert steps[0]["with"]["persist-credentials"] is False
        if job.format != "exit":
            upload = steps[-1]["with"]
            assert upload["name"] == f"change-intel-result-{jid}" and upload["path"] == job.results
            # the gate (--require-fingerprints) trusts the file only through the job's own output
            assert steps[-2]["id"] == "change-intel-fingerprint" and f"sha256sum {job.results}" in steps[-2]["run"]
            assert j["outputs"] == {"result-sha256": "${{ steps.change-intel-fingerprint.outputs.sha256 }}"}
        else:
            assert "outputs" not in j
    assert "--require-fingerprints" in jobs["gate"]["steps"][-1]["run"]
    assert jobs["decide"]["outputs"]["handover"] == "${{ steps.fingerprint.outputs.files }}"

    req = (dest / "requirements.txt").read_text(encoding="utf-8")
    for name, version in setup_demo_repo.CLIENT_REQUIREMENTS.items():
        assert f"{name}=={version}\n" in req
    git("checkout", "-q", "demo/06-yaml-import")
    assert "yaml.FullLoader" in (dest / "app.py").read_text(encoding="utf-8")
    assert (dest / "requirements.txt").read_text(encoding="utf-8") == req + "pyyaml==5.3.1\n"
    assert git("log", "-1", "--format=%s").strip() == "Import notes from YAML"
    assert tomllib.loads((dest / ".change-intel" / "catalogue.toml").read_text(encoding="utf-8"))["schema"] == 1

    with pytest.raises(SystemExit):
        setup_demo_repo.main([str(tmp_path / "x"), "--client", "--engine-image", "ghcr.io/o/c:latest"])
    with pytest.raises(SystemExit):
        setup_demo_repo.main([str(tmp_path / "y"), "--client", "--engine-image", image, "--m3"])


def test_setup_rejects_bad_inputs(tmp_path):
    import setup_demo_repo
    with pytest.raises(SystemExit):
        setup_demo_repo.build(tmp_path / "a", "not a repo", "main", "http://x")
    with pytest.raises(SystemExit):
        setup_demo_repo.build(tmp_path / "b", "o/r", "main; rm -rf /", "http://x")


@needs_git
def test_run_demo_offline(tmp_path, capsys):
    import run_demo
    assert run_demo.main(["--use-expected", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "| 03-authz-removal | high | 4 | yes | - |" in out
    assert "| 01-benign | none | 0 | no | - |" in out
    assert "| 04-dockerfile-change | medium | 3 | no | - |" in out
    assert "| 05-new-endpoint | low | 5 | no | - |" in out
    comment = (tmp_path / "03-authz-removal" / "comment.md").read_text(encoding="utf-8")
    assert "**HIGH** risk · human review required" in comment
    m = json.loads((tmp_path / "02-dependency-bump" / "matrix.json").read_text(encoding="utf-8"))
    assert [e["id"] for e in m["include"]] == ["sast_semgrep", "sca_trivy", "secrets_gitleaks",
                                               "sca_osv_scanner", "sca_trivy_all"]


def test_matrix_for_demo_high(tmp_path):
    m, info = matrix.build(load_catalogue(), json.loads((DEMO / "expected" / "03-authz-removal.json").read_text()))
    assert info["review_required"] is True
    assert {"authz_two_user_tests", "sast_semgrep"} <= {e["id"] for e in m["include"]}
