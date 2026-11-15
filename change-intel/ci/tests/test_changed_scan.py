"""ci/sast/changed_scan.py: changed files only, findings on added lines only, exit codes (fake tool, no network)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import CI_DIR

sys.path.insert(0, str(CI_DIR / "sast"))
import changed_scan as cs  # noqa: E402

PY = sys.executable
GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}

# Fake scanner: records its argv, then writes a SARIF with one result per line of the scanned files that
# contains "VULN" (or per --lines N override), exiting with the code in FAKE_EXIT (default 1 = findings).
FAKE = r'''
import json, os, sys
args = sys.argv[1:]
out = args[args.index("-o") + 1]
files = args[args.index("-o") + 2:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(files) + "\n")
results = []
for name in files:
    for n, line in enumerate(open(name, encoding="utf-8"), 1):
        if "VULN" in line:
            results.append({"ruleId": "X1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": name.removeprefix("./")}, "region": {"startLine": n}}}]})
if os.environ.get("FAKE_BAD_SARIF"):
    open(out, "w").write("not json")
else:
    json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fake"}}, "results": results}]}, open(out, "w"))
sys.exit(int(os.environ.get("FAKE_EXIT", "1")))
'''


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True,
                          env={**os.environ, **GIT_ENV}).stdout.strip()


def commit(repo: Path, files: dict[str, str | None]) -> str:
    for name, text in files.items():
        p = repo / name
        if text is None:
            p.unlink()
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "c")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def env(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    fake = tmp_path / "fake_tool.py"
    fake.write_text(FAKE, encoding="utf-8")
    log = tmp_path / "calls.log"
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.delenv("FAKE_EXIT", raising=False)
    monkeypatch.delenv("FAKE_BAD_SARIF", raising=False)

    def scan(base, head, include=("**/*.py",), tool=None):
        report = tmp_path / "out" / "r.sarif"
        argv = ["--repo", str(repo), "--base", base, "--head", head, "--report", str(report)]
        for i in include:
            argv += ["--include", i]
        argv += ["--", *(tool or [PY, str(fake), "-o", "@OUT@", "@FILES@"])]
        rc = cs.main(argv)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.is_file() else []
        data = json.loads(report.read_text()) if report.is_file() else None
        return rc, calls, data
    return repo, scan


def results(data) -> list[tuple[str, int]]:
    return [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
             r["locations"][0]["physicalLocation"]["region"]["startLine"])
            for run in data["runs"] for r in run["results"]]


def test_only_changed_matching_files_are_passed(env):
    repo, scan = env
    base = commit(repo, {"a.py": "x = 1\n", "b.py": "y = 1\n", "c.js": "z = 1\n"})
    head = commit(repo, {"a.py": "x = 2\n", "c.js": "z = 2\n", "sub/d.py": "w = 1\n"})
    rc, calls, data = scan(base, head)
    assert rc == 0 and calls == [["./a.py", "./sub/d.py"]]
    assert results(data) == []


def test_finding_on_unchanged_line_is_dropped(env):
    repo, scan = env
    base = commit(repo, {"a.py": "bad = 1  # VULN old\nok = 1\n"})
    head = commit(repo, {"a.py": "bad = 1  # VULN old\nok = 2\n"})
    rc, calls, data = scan(base, head)
    assert calls == [["./a.py"]]  # the tool did look at the file
    assert rc == 0 and results(data) == []


def test_finding_on_added_line_is_exit_1(env):
    repo, scan = env
    base = commit(repo, {"a.py": "bad = 1  # VULN old\nok = 1\n"})
    head = commit(repo, {"a.py": "bad = 1  # VULN old\nok = 1\nnew = 1  # VULN new\n"})
    rc, _, data = scan(base, head)
    assert rc == 1 and results(data) == [("a.py", 3)]


def test_new_file_counts_fully(env):
    repo, scan = env
    base = commit(repo, {"a.py": "ok = 1\n"})
    head = commit(repo, {"n.py": "x = 1\ny = 2  # VULN\n"})
    rc, _, data = scan(base, head)
    assert rc == 1 and results(data) == [("n.py", 2)]


def test_no_matching_files_is_exit_0_and_the_tool_is_not_run(env):
    repo, scan = env
    base = commit(repo, {"a.py": "ok = 1\n", "r.md": "x\n"})
    head = commit(repo, {"r.md": "y  VULN\n"})
    rc, calls, data = scan(base, head)
    assert rc == 0 and calls == [] and data["runs"] == []


def test_deleted_file_is_not_scanned(env):
    repo, scan = env
    base = commit(repo, {"a.py": "x  # VULN\n", "b.py": "ok = 1\n"})
    head = commit(repo, {"a.py": None, "b.py": "ok = 2\n"})
    rc, calls, _ = scan(base, head)
    assert rc == 0 and calls == [["./b.py"]]


def test_file_named_like_an_option(env):
    repo, scan = env
    base = commit(repo, {"ok.py": "ok = 1\n"})
    head = commit(repo, {"-name.py": "x = 1  # VULN\n"})
    rc, calls, data = scan(base, head)
    assert calls == [["./-name.py"]]
    assert rc == 1 and results(data) == [("-name.py", 1)]


@pytest.mark.parametrize("code", [2, 3, 127])
def test_tool_crash_is_exit_2(env, monkeypatch, code):
    repo, scan = env
    base = commit(repo, {"a.py": "ok = 1\n"})
    head = commit(repo, {"a.py": "x = 1  # VULN\n"})
    monkeypatch.setenv("FAKE_EXIT", str(code))
    assert scan(base, head)[0] == 2


def test_exit_0_with_findings_is_still_reported(env, monkeypatch):
    repo, scan = env
    base = commit(repo, {"a.py": "ok = 1\n"})
    head = commit(repo, {"a.py": "x = 1  # VULN\n"})
    monkeypatch.setenv("FAKE_EXIT", "0")
    assert scan(base, head)[0] == 1


def test_unreadable_sarif_is_exit_2(env, monkeypatch):
    repo, scan = env
    base = commit(repo, {"a.py": "ok = 1\n"})
    head = commit(repo, {"a.py": "x = 1\n"})
    monkeypatch.setenv("FAKE_BAD_SARIF", "1")
    assert scan(base, head)[0] == 2


def test_missing_tool_and_bad_input_are_exit_2(env):
    repo, scan = env
    base = commit(repo, {"a.py": "ok = 1\n"})
    head = commit(repo, {"a.py": "x = 1\n"})
    assert scan(base, head, tool=["no-such-scanner-xyz", "-o", "@OUT@", "@FILES@"])[0] == 2
    assert scan(base, "no-such-ref")[0] == 2
    assert cs.main(["--repo", str(repo), "--base", base, "--head=--evil", "--include", "*.py", "--report", "r.sarif",
                    "--", "t", "@OUT@"]) == 2
    assert scan(base, head, tool=[PY, "-c", "pass"])[0] == 2  # no @OUT@


def test_many_files_run_in_batches(env):
    repo, scan = env
    base = commit(repo, {"keep.py": "ok = 1\n"})
    head = commit(repo, {f"f{i:03}.py": f"x = {i}\n" for i in range(cs.BATCH + 5)})
    rc, calls, _ = scan(base, head)
    assert rc == 0 and [len(c) for c in calls] == [cs.BATCH, 5]


def test_globs_and_dirs_token(env):
    repo, scan = env
    base = commit(repo, {"keep.py": "ok = 1\n"})
    head = commit(repo, {"src/a.ts": "x\n", "src/b.tsx": "y\n", "lib/c.ts": "z\n", "node_modules/m/i.ts": "q\n"})
    argv = cs.build_command(["t", "@DIRS@", "-o", "@OUT@"], ["src/a.ts", "lib/c.ts", "top.ts"], "/o")
    assert argv == ["t", "./lib", "./src", "./.", "-o", "/o"] or argv == ["t", "./.", "./lib", "./src", "-o", "/o"]
    assert cs.changed_files(str(repo), base, head, ["**/*.ts", "**/*.tsx"]) == ["lib/c.ts", "src/a.ts", "src/b.tsx"]


def test_uri_forms():
    repo = Path(__file__).resolve().parent
    assert cs._uri_to_rel("./a/b.py", repo) == "a/b.py"
    assert cs._uri_to_rel("a/b%20c.py", repo) == "a/b c.py"
    assert cs._uri_to_rel((repo / "x.py").as_uri(), repo) == "x.py"
