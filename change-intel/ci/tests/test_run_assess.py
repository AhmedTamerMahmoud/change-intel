"""ci/run_assess.py: right model choice, and always a valid assessment (fail-closed)."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

import run_assess
from ci_common import load_assessment
from conftest import FIXTURES

FAKE_ENGINE = r'''
import json, sys, time
args = sys.argv[1:]
mode = {mode!r}
out = args[args.index("--out") + 1]
model = args[args.index("--model") + 1]
open(sys.argv[0] + ".args", "w").write(json.dumps(args))
if mode == "ok":
    a = json.load(open({fixture!r}))
    a["model"] = model
    json.dump(a, open(out, "w"))
elif mode == "crash":
    print("Traceback: boom", file=sys.stderr); sys.exit(1)
elif mode == "garbage":
    open(out, "w").write("{{not json")
elif mode == "invalid":
    json.dump({{"schema": 1, "risk_level": "extreme"}}, open(out, "w"))
elif mode == "silent":
    pass
elif mode == "slow":
    time.sleep(10)
'''


def engine(tmp_path: Path, mode: str) -> str:
    script = tmp_path / f"engine_{mode}.py"
    script.write_text(FAKE_ENGINE.format(mode=mode, fixture=str(FIXTURES / "high.json")), encoding="utf-8")
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"


def run(tmp_path, mode, *extra, monkeypatch=None):
    out = tmp_path / "assessment.json"
    gh = tmp_path / "gh_output"
    rc = run_assess.main(["--repo", str(tmp_path), "--base", "a" * 40, "--head", "b" * 40, "--out", str(out),
                          "--engine-cmd", engine(tmp_path, mode), "--github-output", str(gh), *extra])
    a, problems = load_assessment(out)
    return rc, a, problems, dict(l.split("=", 1) for l in gh.read_text().splitlines())


@pytest.fixture(autouse=True)
def no_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)


def test_choose_model():
    assert run_assess.choose_model("none", "claude-sonnet-5-5", {}) == ("none", "default")
    assert run_assess.choose_model("none", "claude-sonnet-5-5", {"ANTHROPIC_API_KEY": "  "}) == ("none", "default")
    assert run_assess.choose_model("none", "claude-sonnet-5-5", {"ANTHROPIC_API_KEY": "sk-x"}) == \
        ("claude-sonnet-5-5", "anthropic")
    assert run_assess.choose_model("", "c", {}) == ("none", "default")
    assert run_assess.choose_model("none", "c", {"OPENROUTER_API_KEY": "k"}) == ("openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b", "openrouter")
    assert run_assess.choose_model("none", "c", {"OPENROUTER_API_KEY": "k", "ANTHROPIC_API_KEY": "a"}) == ("c", "anthropic")
    assert run_assess.choose_model("none", "c", {"OPENROUTER_API_KEY": "k"}, openrouter_model="") == ("none", "default")


def test_openrouter_when_its_key_is_set(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-test")
    rc, a, _, out = run(tmp_path, "ok", "--openrouter-model", "z-ai/glm-4.7")
    assert a["model"] == "openrouter:z-ai/glm-4.7" and out["model"] == "openrouter:z-ai/glm-4.7"


def test_engine_success(tmp_path):
    rc, a, problems, out = run(tmp_path, "ok")
    assert rc == 0 and problems == []
    assert a["risk_level"] == "high" and a["model"] == "none"
    assert out == {"risk": "high", "human_review": "true", "model": "none", "fallback": "false"}


def test_anthropic_when_key_is_set(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    rc, a, _, out = run(tmp_path, "ok", "--anthropic-model", "claude-sonnet-5-5")
    assert a["model"] == "claude-sonnet-5-5" and out["model"] == "claude-sonnet-5-5"


def test_command_line_passed_to_engine(tmp_path):
    desc = tmp_path / "pr.txt"
    desc.write_text("title", encoding="utf-8")
    run(tmp_path, "ok", "--description", str(desc), "--summary", str(tmp_path / "s.md"), "--id", "pr-7")
    args = json.loads((tmp_path / "engine_ok.py.args").read_text())
    assert args[0] == "assess"
    for flag in ["--repo", "--base", "--head", "--model", "--out", "--policy", "--description", "--summary"]:
        assert flag in args
    assert args[args.index("--id") + 1] == "pr-7"


def test_default_engine_command_uses_uv(tmp_path):
    class A:
        engine_cmd = None
        engine_dir = "eng"
        repo, base, head, out, catalogue, id = "t", "b", "h", "o.json", None, None
        description = summary = meta = None
    assert run_assess.engine_command(A, "none", "default")[:6] == ["uv", "run", "--project", "eng", "--frozen", "change-intel"]
    assert "--extra" in run_assess.engine_command(A, "claude-sonnet-5-5", "anthropic")


@pytest.mark.parametrize("mode,error", [
    ("crash", "engine exited with 1: Traceback: boom"),
    ("garbage", "invalid assessment"),
    ("invalid", "invalid assessment"),
    ("silent", "engine wrote no assessment"),
])
def test_fallback(tmp_path, mode, error):
    rc, a, problems, out = run(tmp_path, mode)
    assert rc == 0 and problems == []
    assert a["human_review"] is True and a["risk_level"] == "medium"
    assert a["tests"]["baseline"] == ["sast_semgrep", "sca_trivy", "secrets_gitleaks"]
    # fail closed: the engine could not choose, so every catalogue test runs (CLAUDE.md "safe fallback")
    cat = run_assess.load_catalogue(None)
    assert [t["id"] for t in a["tests"]["added"]] == cat.added_ids and len(cat.added_ids) > 10
    assert any(error in e for e in a["errors"]), a["errors"]
    assert out["fallback"] == "true" and out["human_review"] == "true"


def test_timeout_falls_back(tmp_path):
    rc, a, _, _ = run(tmp_path, "slow", "--timeout", "1")
    assert rc == 0 and "timed out" in a["errors"][0]


def test_missing_engine_falls_back(tmp_path):
    out = tmp_path / "a.json"
    rc = run_assess.main(["--repo", ".", "--base", "x", "--head", "y", "--out", str(out),
                          "--engine-cmd", "definitely-not-a-real-binary-xyz"])
    a, problems = load_assessment(out)
    assert rc == 0 and problems == [] and "could not start" in a["errors"][0]


def test_stale_output_is_not_reused(tmp_path):
    out = tmp_path / "assessment.json"
    out.write_text((FIXTURES / "none.json").read_text(), encoding="utf-8")
    _, a, _, _ = run(tmp_path, "silent")
    assert a["errors"] == ["engine wrote no assessment"]


def test_choose_model_single_openrouter_model_still_works():
    assert run_assess.choose_model("none", "c", {"OPENROUTER_API_KEY": "k"}, openrouter_model="z-ai/glm-4.7") == \
        ("openrouter:z-ai/glm-4.7", "openrouter")
    assert run_assess.choose_model("none", "c", {"OPENROUTER_API_KEY": "k"}, openrouter_model=" a/b + c/d ") == \
        ("openrouter:a/b+openrouter:c/d", "openrouter")
