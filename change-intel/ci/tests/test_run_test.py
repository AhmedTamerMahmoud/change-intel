"""ci/run_test.py: runs catalogue commands only, maps exit codes to statuses, handles the app."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest

import run_test

PY = sys.executable.replace("\\", "/")


def write_catalogue(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "tests.toml"
    p.write_text('baseline = ["base_ok"]\n[tests.base_ok]\nrunner = "cmd"\ncategories = []\n'
                 f'commands = [["{PY}", "-c", "pass"]]\n' + body, encoding="utf-8")
    return p


def run(tmp_path, cat, tid, *extra):
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    reports = tmp_path / "reports" / tid
    rc = run_test.main([tid, "--catalogue", str(cat), "--target", str(target), "--reports", str(reports), *extra])
    result = json.loads((reports / "result.json").read_text()) if (reports / "result.json").is_file() else None
    return rc, result


@pytest.mark.parametrize("code,status,rc", [(0, "passed", 0), (1, "findings", 1), (3, "error", 1)])
def test_exit_code_mapping(tmp_path, code, status, rc):
    cat = write_catalogue(tmp_path, f'[tests.t]\nrunner = "cmd"\ncategories = ["containers"]\n'
                                    f'commands = [["{PY}", "-c", "import sys; sys.exit({code})"]]\nfindings_exit = [1]\n')
    got_rc, result = run(tmp_path, cat, "t")
    assert (got_rc, result["status"]) == (rc, status)
    assert result["exit_codes"] == [code]


def test_findings_can_be_non_blocking(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.t]\nrunner = "cmd"\ncommands = [["{PY}", "-c", "raise SystemExit(1)"]]\n')
    rc, result = run(tmp_path, cat, "t", "--no-fail-on-findings")
    assert rc == 0 and result["status"] == "findings"


def test_error_wins_over_findings(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.t]\nrunner = "cmd"\ncommands = [["{PY}", "-c", "raise SystemExit(1)"], '
                                    f'["{PY}", "-c", "raise SystemExit(2)"]]\nfindings_exit = [1]\n')
    assert run(tmp_path, cat, "t")[1]["status"] == "error"


def test_unknown_id_refused(tmp_path, capsys):
    cat = write_catalogue(tmp_path, "")
    rc, result = run(tmp_path, cat, "rm -rf /")
    assert rc == 2 and result is None
    assert "not in the catalogue" in capsys.readouterr().err


def test_bad_ref_refused(tmp_path):
    cat = write_catalogue(tmp_path, "")
    assert run(tmp_path, cat, "base_ok", "--base", "$(reboot)")[0] == 2


def test_placeholders_and_stdout(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.t]\nrunner = "cmd"\nstdout_to = "{{reports}}/out-{{n}}.txt"\n'
                                    f'commands = [["{PY}", "-c", "import sys; print(sys.argv[1:])", "{{base}}", "{{head}}", "{{target}}"]]\n')
    rc, result = run(tmp_path, cat, "t", "--base", "abc", "--head", "def")
    assert rc == 0
    out = (tmp_path / "reports" / "t" / "out-0.txt").read_text()
    assert "'abc', 'def'" in out and "target" in out
    assert result["reports"] == ["out-0.txt"]


def test_missing_placeholder_value_is_an_error(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.t]\nrunner = "cmd"\ncommands = [["{PY}", "-c", "pass", "{{base}}"]]\n')
    rc, result = run(tmp_path, cat, "t")
    assert result["status"] == "error" and "{base}" in result["detail"]


def test_missing_tool_is_an_error(tmp_path):
    cat = write_catalogue(tmp_path, '[tests.t]\nrunner = "cmd"\ncommands = [["no-such-scanner-xyz"]]\n')
    rc, result = run(tmp_path, cat, "t")
    assert result["status"] == "error" and "not installed" in result["detail"]


def test_applies_to_and_each(tmp_path):
    cat = write_catalogue(tmp_path, f'''[tests.lint]
runner = "each"
each = ["**/Dockerfile", "**/Dockerfile.*"]
stdout_to = "{{reports}}/lint-{{n}}.txt"
commands = [["{PY}", "-c", "import sys; print(sys.argv[1])", "{{file}}"]]
[tests.iac]
runner = "cmd"
applies_to = ["**/*.tf"]
commands = [["{PY}", "-c", "pass"]]
''')
    rc, result = run(tmp_path, cat, "lint")
    assert result["status"] == "not_applicable" and rc == 0
    rc, result = run(tmp_path, cat, "iac")
    assert result["status"] == "not_applicable"
    t = tmp_path / "target"
    (t / "svc" / "a").mkdir(parents=True)
    (t / "Dockerfile").write_text("FROM x\n")
    (t / "svc" / "a" / "Dockerfile.prod").write_text("FROM x\n")
    (t / "node_modules" / "p").mkdir(parents=True)
    (t / "node_modules" / "p" / "Dockerfile").write_text("FROM x\n")
    rc, result = run(tmp_path, cat, "lint")
    assert result["status"] == "passed"
    outs = sorted((tmp_path / "reports" / "lint").glob("lint-*.txt"))
    assert [o.read_text().strip() for o in outs] == ["Dockerfile", "svc/a/Dockerfile.prod"]


@pytest.mark.parametrize("pattern,path,hit", [
    ("**/*.tf", "main.tf", True), ("**/*.tf", "infra/prod/main.tf", True), ("*.tf", "infra/main.tf", False),
    (".github/workflows/*.yml", ".github/workflows/ci.yml", True),
    (".github/workflows/*.yml", ".github/workflows/sub/ci.yml", False),
    ("**/Dockerfile", "Dockerfile", True), ("**/Dockerfile", "a/Dockerfile.dev", False),
])
def test_glob(pattern, path, hit):
    assert bool(run_test.glob_regex(pattern).match(path)) is hit


@pytest.mark.parametrize("dockerfiles,changed,want", [
    (["Dockerfile"], ["README.md"], ["Dockerfile"]),                       # root context = the whole repo
    (["api/Dockerfile", "web/Dockerfile"], ["api/requirements.txt"], ["api/Dockerfile"]),
    (["api/Dockerfile", "web/Dockerfile"], ["web/Dockerfile"], ["web/Dockerfile"]),
    (["api/Dockerfile", "web/Dockerfile"], ["docs/index.md"], []),
    (["api/Dockerfile"], ["api-old/app.py"], []),                          # a prefix of the folder name is not inside it
    (["svc/a/Dockerfile.prod"], ["svc/a/src/main.go"], ["svc/a/Dockerfile.prod"]),
])
def test_affected_dockerfiles(dockerfiles, changed, want):
    assert run_test.affected_dockerfiles(dockerfiles, changed) == want


GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com"}


def git(repo: Path, *args: str) -> str:
    import os
    import subprocess
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True,
                          env={**os.environ, **GIT_ENV}).stdout.strip()


def two_dockerfile_repo(t: Path) -> tuple[str, str]:
    """api/ and web/ each with a Dockerfile; the head commit changes only api/requirements.txt."""
    for svc in ("api", "web"):
        (t / svc).mkdir(parents=True)
        (t / svc / "Dockerfile").write_text("FROM scratch\n")
        (t / svc / "requirements.txt").write_text("flask==3.1.2\n")
    git(t, "init", "-q")
    git(t, "add", "-A")
    git(t, "commit", "-q", "-m", "base")
    base = git(t, "rev-parse", "HEAD")
    (t / "api" / "requirements.txt").write_text("flask==3.1.3\n")
    git(t, "commit", "-q", "-am", "head")
    return base, git(t, "rev-parse", "HEAD")


def test_changed_paths(tmp_path):
    t = tmp_path / "target"
    t.mkdir()
    base, head = two_dockerfile_repo(t)
    assert run_test.changed_paths(t, base, head) == ["api/requirements.txt"]
    assert run_test.changed_paths(t, "", head) is None
    assert run_test.changed_paths(t, "0" * 40, head) is None  # unknown commit: git fails


IMAGE_TEST = '''[tests.img]
runner = "image"
scope = "changed"
each = ["**/Dockerfile"]
commands = [["scanner", "{image}"]]
'''


def record_image_runs(monkeypatch) -> list[list[str]]:
    """Replace process execution in the runner: docker and the scanner only record their argv."""
    calls: list[list[str]] = []

    def fake_run(self, argv, stdout_to=None, cwd=None, idx=-1):
        calls.append(argv)
        self.codes.append(0)
        self.cmd_index.append(idx)
        return 0
    monkeypatch.setattr(run_test.Runner, "run", fake_run)
    return calls


def built(calls: list[list[str]]) -> list[str]:
    return [Path(c[c.index("-f") + 1]).parent.name for c in calls if c[:2] == ["docker", "build"]]


def test_image_scope_builds_only_affected_dockerfiles(tmp_path, monkeypatch):
    t = tmp_path / "target"
    t.mkdir()
    base, head = two_dockerfile_repo(t)
    calls = record_image_runs(monkeypatch)
    cat = write_catalogue(tmp_path, IMAGE_TEST)
    rc, result = run(tmp_path, cat, "img", "--base", base, "--head", head)
    assert built(calls) == ["api"]
    assert result["status"] == "passed" and "built 1 of 2 Dockerfiles" in result["detail"]


def test_image_scope_without_refs_builds_everything(tmp_path, monkeypatch):
    """Fail closed: when the changed files are unknown, every Dockerfile is built."""
    t = tmp_path / "target"
    t.mkdir()
    two_dockerfile_repo(t)
    calls = record_image_runs(monkeypatch)
    rc, result = run(tmp_path, cat := write_catalogue(tmp_path, IMAGE_TEST), "img")
    assert built(calls) == ["api", "web"] and "built every Dockerfile" in result["detail"]
    calls.clear()
    rc, result = run(tmp_path, cat, "img", "--base", "0" * 40, "--head", "1" * 40)
    assert built(calls) == ["api", "web"]


def test_image_scope_nothing_affected_is_not_applicable(tmp_path, monkeypatch):
    t = tmp_path / "target"
    t.mkdir()
    base, _ = two_dockerfile_repo(t)
    (t / "docs").mkdir()
    (t / "docs" / "index.md").write_text("hi\n")
    git(t, "add", "-A")
    git(t, "commit", "-q", "-m", "docs")
    head = git(t, "rev-parse", "HEAD")
    calls = record_image_runs(monkeypatch)
    rc, result = run(tmp_path, write_catalogue(tmp_path, IMAGE_TEST), "img", "--base", f"{head}~1", "--head", head)
    assert result["status"] == "not_applicable" and rc == 0 and calls == []


def test_image_without_scope_builds_everything(tmp_path, monkeypatch):
    t = tmp_path / "target"
    t.mkdir()
    base, head = two_dockerfile_repo(t)
    calls = record_image_runs(monkeypatch)
    rc, result = run(tmp_path, write_catalogue(tmp_path, IMAGE_TEST.replace('scope = "changed"\n', "")), "img",
                     "--base", base, "--head", head)
    assert built(calls) == ["api", "web"] and result["detail"] == ""


ZAP_API_TEST = '''[tests.api]
runner = "zap"
zap_script = "zap-api-scan.py"
each = ["**/openapi*.yaml"]
needs_app = true
zap_args = ["-t", "{spec}", "-f", "openapi", "-O", "{app_url}", "-J", "zap-api-{n}.json"]
'''


def test_zap_api_scan_copies_each_spec_and_passes_it(tmp_path, monkeypatch):
    port = free_port()
    t = tmp_path / "target"
    (t / "svc").mkdir(parents=True)
    (t / "openapi.yaml").write_text("openapi: 3.0.3\n")
    (t / "svc" / "openapi.v2.yaml").write_text("openapi: 3.0.3\n")
    calls = record_image_runs(monkeypatch)
    monkeypatch.setattr(run_test, "zap_image", lambda lock: "zap@sha256:" + "a" * 64)
    start = f'"{PY}" -m http.server {port} --bind 127.0.0.1'
    rc, result = run(tmp_path, write_catalogue(tmp_path, ZAP_API_TEST), "api", "--app-start", start,
                     "--app-url", f"http://127.0.0.1:{port}/", "--app-timeout", "20")
    assert result["status"] == "passed", result
    zap = [c for c in calls if c[:2] == ["docker", "run"]]
    assert len(zap) == 2
    for n, c in enumerate(zap):
        assert c[c.index("-t") + 1] == f"/zap/wrk/spec-{n}.yaml"
        assert c[c.index("-O") + 1] == f"http://127.0.0.1:{port}/" and f"zap-api-{n}.json" in c
        assert c[c.index("-v") + 1].endswith(":/zap/wrk/:rw")
    reports = tmp_path / "reports" / "api"
    assert (reports / "spec-0.yaml").is_file() and (reports / "spec-1.yaml").is_file()


def test_zap_api_scan_without_a_spec_is_not_applicable_before_the_app_starts(tmp_path, monkeypatch):
    """A routes change in a repo with no API definition: nothing to scan, so it passes without needing an app."""
    calls = record_image_runs(monkeypatch)
    rc, result = run(tmp_path, write_catalogue(tmp_path, ZAP_API_TEST), "api")
    assert result["status"] == "not_applicable" and rc == 0 and calls == []


def test_zap_api_scan_with_a_spec_but_no_app_fails_closed(tmp_path, monkeypatch):
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "openapi.yaml").write_text("openapi: 3.0.3\n")
    record_image_runs(monkeypatch)
    rc, result = run(tmp_path, write_catalogue(tmp_path, ZAP_API_TEST), "api")
    assert result["status"] == "skipped" and rc == 1


def test_needs_app_without_url_is_skipped(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.dast]\nrunner = "authz"\nneeds_app = true\nauthz_args = ["{{app_url}}"]\n')
    rc, result = run(tmp_path, cat, "dast")
    assert result["status"] == "skipped" and rc == 1
    rc, result = run(tmp_path, cat, "dast", "--allow-skipped")
    assert rc == 0


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_app_is_started_and_stopped(tmp_path):
    port = free_port()
    cat = write_catalogue(tmp_path, f'''[tests.probe]
runner = "cmd"
needs_app = true
commands = [["{PY}", "-c", "import sys, urllib.request; urllib.request.urlopen(sys.argv[1]); print('ok')", "{{app_url}}"]]
''')
    # a `cmd` test here, but the app start/stop path is the same one zap/authz tests use
    start = f'"{PY}" -m http.server {port} --bind 127.0.0.1'
    rc, result = run(tmp_path, cat, "probe", "--app-start", start, "--app-url", f"http://127.0.0.1:{port}/",
                     "--app-timeout", "20")
    assert result["status"] == "passed", result
    import time
    deadline = time.monotonic() + 10  # the app's process group was killed; give the OS a moment
    while True:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                break
        assert time.monotonic() < deadline, "the app is still listening after the test"
        time.sleep(0.2)


def test_app_that_dies_is_reported_fast(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.probe]\nrunner = "cmd"\nneeds_app = true\ncommands = [["{PY}", "-c", "pass"]]\n')
    rc, result = run(tmp_path, cat, "probe", "--app-start", f'"{PY}" -c "raise SystemExit(3)"',
                     "--app-url", f"http://127.0.0.1:{free_port()}/", "--app-timeout", "60")
    assert result["status"] == "error" and "exited with 3" in result["detail"]
    assert result["duration_s"] < 30


def test_app_url_must_be_http(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.probe]\nrunner = "cmd"\nneeds_app = true\ncommands = [["{PY}", "-c", "pass"]]\n')
    rc, result = run(tmp_path, cat, "probe", "--app-url", "file:///etc/passwd")
    assert result["status"] == "error"


def test_timeout(tmp_path):
    cat = write_catalogue(tmp_path, f'[tests.t]\nrunner = "cmd"\ncommands = [["{PY}", "-c", "import time; time.sleep(5)"]]\n')
    rc, result = run(tmp_path, cat, "t", "--timeout", "1")
    assert result["status"] == "error" and "timed out" in result["detail"]


def test_findings_are_counted(tmp_path):
    reports = tmp_path / "r"
    reports.mkdir()
    (reports / "a.sarif").write_text(json.dumps({"runs": [{"results": [1, 2]}, {"results": [3]}]}))
    (reports / "authz.json").write_text(json.dumps({"failed": 2, "results": []}))
    (reports / "result.json").write_text(json.dumps({"failed": 99, "results": []}))
    (reports / "junk.json").write_text("[1, 2]")
    assert run_test.count_findings(reports) == 5
    assert run_test.count_findings(tmp_path / "missing") is None


def test_step_summary(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    cat = write_catalogue(tmp_path, "")
    run(tmp_path, cat, "base_ok")
    assert "**base_ok**" in summary.read_text(encoding="utf-8")


def test_real_catalogue_commands_resolve(catalogue, tmp_path):
    """Every command in the shipped catalogue substitutes cleanly with full values."""
    values = {"target": "/t", "reports": "/r", "engine": "/e", "policy": "/p", "base": "b" * 40, "head": "c" * 40,
              "file": "Dockerfile", "image": "img:0", "app_url": "http://127.0.0.1:5000", "spec": "/zap/wrk/spec-0.yaml",
              "n": "0"}
    for t in catalogue.tests.values():
        for argv in t.raw.get("commands", []) + [t.raw.get("zap_args", []), t.raw.get("authz_args", [])]:
            for a in argv:
                out = run_test.substitute(a, values)
                assert not run_test.PLACEHOLDER.search(out)


def test_per_command_findings_exit(tmp_path):
    cat = write_catalogue(tmp_path, f'''[tests.t]
runner = "cmd"
commands = [["{PY}", "-c", "raise SystemExit(1)"], ["{PY}", "-c", "raise SystemExit(1)"]]
findings_exit = [[1], [10]]
''')
    rc, result = run(tmp_path, cat, "t")
    assert result["status"] == "error" and "[1]" in result["detail"]  # second tool's 1 = crash
    cat = write_catalogue(tmp_path, f'''[tests.t]
runner = "cmd"
commands = [["{PY}", "-c", "raise SystemExit(0)"], ["{PY}", "-c", "raise SystemExit(12)"]]
findings_exit = [[1], [10, 11, 12]]
''')
    assert run(tmp_path, cat, "t")[1]["status"] == "findings"


def test_findings_codes():
    assert run_test.findings_codes({"findings_exit": [1, 2]}, 5) == {1, 2}
    assert run_test.findings_codes({"findings_exit": [[1], [3]]}, 1) == {3}
    assert run_test.findings_codes({"findings_exit": [[1], [3]]}, -1) == set()
    assert run_test.findings_codes({}, 0) == {1}
    assert run_test.findings_codes({"findings_exit": [1]}, -2) == set()


def test_child_env_strips_tokens():
    base = {"PATH": "/bin", "GH_TOKEN": "t", "GITHUB_TOKEN": "t", "ANTHROPIC_API_KEY": "k", "HOME": "/h"}
    assert run_test.child_env(base=base) == {"PATH": "/bin", "HOME": "/h"}
    assert run_test.child_env(["GH_TOKEN"], base=base)["GH_TOKEN"] == "t"
    assert "GH_TOKEN" not in run_test.child_env(["GH_TOKEN"], base={"GH_TOKEN": ""})  # empty breaks zizmor


def test_tools_and_app_do_not_see_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "secret-token")
    cat = write_catalogue(tmp_path, f'''[tests.t]
runner = "cmd"
stdout_to = "{{reports}}/env.txt"
commands = [["{PY}", "-c", "import os; print(os.environ.get('GH_TOKEN', 'none'))"]]
[tests.z]
runner = "cmd"
pass_env = ["GH_TOKEN"]
stdout_to = "{{reports}}/env.txt"
commands = [["{PY}", "-c", "import os; print(os.environ.get('GH_TOKEN', 'none'))"]]
''')
    run(tmp_path, cat, "t")
    run(tmp_path, cat, "z")
    assert (tmp_path / "reports" / "t" / "env.txt").read_text().strip() == "none"
    assert (tmp_path / "reports" / "z" / "env.txt").read_text().strip() == "secret-token"


def test_app_test_without_its_config_is_skipped_not_passed(tmp_path):
    cat = write_catalogue(tmp_path, f'''[tests.authz]
runner = "authz"
needs_app = true
applies_to = [".change-intel/authz.toml"]
authz_args = ["{{app_url}}"]
''')
    rc, result = run(tmp_path, cat, "authz", "--app-url", "http://127.0.0.1:9")
    assert result["status"] == "skipped" and "authz.toml" in result["detail"] and rc == 1
