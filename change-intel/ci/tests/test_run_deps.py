"""ci/run_deps.py: review only for dependencies this PR adds or changes, fail closed when a manifest changed."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

import run_deps

FAKE_ENGINE = r'''
import json, sys
args = sys.argv[1:]
out = args[args.index("--out") + 1]
mode = {mode!r}
if mode == "crash":
    print("boom", file=sys.stderr); sys.exit(1)
if mode == "lookup_failed":
    json.dump({{"status": "lookup_failed", "checked": 3, "packages": [], "notes": ["could not reach OSV"]}},
              open(out, "w")); sys.exit(2)
pk = json.loads({packages!r})
json.dump({{"status": "ok", "checked": 4, "packages": pk, "notes": [], "vulnerable": len(pk)}}, open(out, "w"))
'''
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@t"}


def pkg(name, verdict, changed, sites=()):
    return {"package": name, "ecosystem": "pypi", "version": "1.0", "file": "requirements.txt", "dev": False,
            "advisories": 2, "changed": changed, "verdict": verdict, "sites": list(sites), "ids": ["GHSA-x"]}


@pytest.fixture
def repo(tmp_path):
    """base: app.py only; head: also changes requirements.txt (a manifest)."""
    r = tmp_path / "repo"
    r.mkdir()
    g = lambda *a: subprocess.run(["git", "-C", str(r), *a], check=True, capture_output=True, env=ENV)  # noqa: E731
    g("init", "-q", "-b", "main")
    (r / "app.py").write_text("x = 1\n")
    g("add", "-A")
    g("commit", "-qm", "base")
    (r / "README.md").write_text("docs\n")
    g("add", "-A")
    g("commit", "-qm", "docs only")
    (r / "requirements.txt").write_text("pyyaml==5.3.1\n")
    g("add", "-A")
    g("commit", "-qm", "dep")
    sha = lambda ref: subprocess.run(["git", "-C", str(r), "rev-parse", ref], capture_output=True,  # noqa: E731
                                     text=True).stdout.strip()
    return r, sha("HEAD~2"), sha("HEAD~1"), sha("HEAD")


def run(tmp_path, repo_dir, base, head, mode="ok", packages=()):
    script = tmp_path / f"engine_{mode}.py"
    script.write_text(FAKE_ENGINE.format(mode=mode, packages=json.dumps(list(packages))), encoding="utf-8")
    out = tmp_path / f"deps_{mode}_{len(packages)}_{head[:6]}"
    gh = out.with_suffix(".gh")
    rc = run_deps.main(["--repo", str(repo_dir), "--base", base, "--head", head, "--out-dir", str(out),
                        "--engine-cmd", f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}",
                        "--github-output", str(gh)])
    r = json.loads((out / "dependencies.json").read_text(encoding="utf-8"))
    return rc, r, (out / "section.md").read_text(encoding="utf-8"), gh.read_text()


def test_changed_reachable_dependency_requires_review(tmp_path, repo):
    r_dir, base, _, head = repo
    rc, r, section, gh = run(tmp_path, r_dir, base, head, packages=[pkg("PyYAML", "reachable", True, ["app.py:5"])])
    assert rc == 0 and r["review_required"] is True and "review_required=true" in gh
    assert "PyYAML 1.0 (pypi): added or changed here" in r["reasons"][0]
    assert "| PyYAML | 1.0 | yes | 2 | yes | `app.py:5` |" in section


def test_pre_existing_or_unreached_advisories_are_information_only(tmp_path, repo):
    r_dir, base, _, head = repo
    pk = [pkg("requests", "reachable", False, ["c.py:1"]), pkg("flask", "not_imported", True),
          pkg("jinja2", "imported_not_affected", True), pkg("pytest", "test_only", True)]
    _, r, section, _ = run(tmp_path, r_dir, base, head, packages=pk)
    assert r["review_required"] is False and "brings in no package with a known vulnerability" in section


def test_unknown_counts_as_reachable(tmp_path, repo):
    r_dir, base, _, head = repo
    _, r, _, _ = run(tmp_path, r_dir, base, head, packages=[pkg("somelib", "unknown", True)])
    assert r["review_required"] is True


@pytest.mark.parametrize("mode", ["crash", "lookup_failed"])
def test_fail_closed_only_when_a_manifest_changed(tmp_path, repo, mode):
    r_dir, base, docs, head = repo
    _, r, section, _ = run(tmp_path, r_dir, base, head, mode=mode)
    assert r["review_required"] is True and "touches a dependency manifest" in r["reasons"][0]
    _, r, _, _ = run(tmp_path, r_dir, base, docs, mode=mode)        # docs-only change: nothing to review
    assert r["review_required"] is False


def test_hostile_package_text_is_inert(tmp_path, repo):
    r_dir, base, _, head = repo
    evil = pkg("<script>alert(1)</script>", "reachable", True, ["@admins see https://evil.example"])
    _, _, section, _ = run(tmp_path, r_dir, base, head, packages=[evil])
    assert "<script>" not in section and "@admins" not in section and "https://evil" not in section


def test_unreadable_diff_assumes_a_manifest_changed(tmp_path):
    assert run_deps.touches_manifest(str(tmp_path), "nope", "nope2") is True
    assert Path(tmp_path).exists()


def test_checkout_not_at_head_fails_closed(tmp_path, repo):
    """reach --all reads the files on disk: if they are not the PR head, the answer would be about other code."""
    r_dir, base, _, head = repo
    subprocess.run(["git", "-C", str(r_dir), "checkout", "-q", base], check=True, capture_output=True)
    _, r, _, _ = run(tmp_path, r_dir, base, head, packages=[pkg("PyYAML", "not_imported", True)])
    assert r["review_required"] is True and "not at --head" in r["error"] and r["report"] is None
