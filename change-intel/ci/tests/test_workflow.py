"""ci/github/*.yml: structure and hardening, plus actionlint and zizmor when they are installed.

The structural checks need PyYAML (`uv run --no-project --with pytest --with pyyaml ...`);
actionlint/zizmor checks are skipped when the binaries are missing (CI installs them with
ci/install_tools.py; locally: `python ci/install_tools.py --dest ~/.local/bin actionlint zizmor`).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import CI_DIR

WORKFLOW = CI_DIR / "github" / "change-intel.yml"
CALLER = CI_DIR / "github" / "example-caller.yml"
# This repository's own test workflow for change-intel/ci, policy and demo.
SELF_TEST = CI_DIR.parents[1] / ".github" / "workflows" / "change-intel-ci.yml"
yaml = pytest.importorskip("yaml")


def load(p: Path) -> dict:
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if True in data:  # PyYAML reads the key `on` as boolean True
        data["on"] = data.pop(True)
    return data


WF = load(WORKFLOW)
CALL = load(CALLER)
JOBS = WF["jobs"]


def steps(job: str) -> list[dict]:
    return JOBS[job].get("steps", [])


def all_steps():
    for name, job in JOBS.items():
        for s in job.get("steps", []):
            yield name, s


def test_is_reusable_with_spec_inputs():
    call = WF["on"]["workflow_call"]
    assert call["inputs"]["model"]["default"] == "none"
    assert call["inputs"]["anthropic-model"]["default"] == "claude-sonnet-5-5"
    assert call["secrets"]["anthropic-api-key"]["required"] is False
    assert {"risk", "human-review"} <= set(call["outputs"])


def test_jobs():
    assert set(JOBS) == {"plan", "baseline", "assess", "merge-check", "dependencies", "comment", "added-tests",
                         "human-review", "gate"}


def test_self_test_workflow_is_hardened():
    st = load(SELF_TEST)
    assert st["permissions"] == {}
    assert st["jobs"]["test"]["permissions"] == {"contents": "read"}
    assert set(st["jobs"]["test"]["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "windows-latest"}


def test_no_dangerous_triggers_anywhere():
    for p in [*(CI_DIR / "github").glob("*.yml"), SELF_TEST]:
        text = p.read_text(encoding="utf-8")
        assert "pull_request_target" not in re.sub(r"#.*", "", text), p.name
        assert "workflow_run" not in re.sub(r"#.*", "", text), p.name
    assert list(CALL["on"]) == ["pull_request"]


def test_least_privilege():
    assert WF["permissions"] == {}
    assert CALL["permissions"] == {}
    allowed = {"contents": {"read"}, "pull-requests": {"read", "write"}, "actions": {"read"}}
    for name, job in JOBS.items():
        assert "permissions" in job, f"{name} has no explicit permissions"
        for scope, level in (job["permissions"] or {}).items():
            assert level in allowed.get(scope, set()), f"{name}: {scope}: {level}"
    assert JOBS["merge-check"]["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert JOBS["dependencies"]["permissions"] == {"contents": "read"}
    assert JOBS["comment"]["permissions"] == {"pull-requests": "write"}
    writers = [n for n, j in JOBS.items() if "write" in (j["permissions"] or {}).values()]
    assert writers == ["comment"]
    assert JOBS["human-review"]["permissions"] == {"actions": "read"}
    readers = [n for n, j in JOBS.items() if "actions" in (j["permissions"] or {})]
    assert readers == ["human-review"]


def test_actions_pinned_to_full_sha_with_version_comment():
    text = WORKFLOW.read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*(\S+)(.*)", text)
    assert uses
    for ref, comment in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"# v\d+\.\d+\.\d+", comment), f"{ref} needs a '# vX.Y.Z' comment"


def test_checkouts_do_not_persist_credentials():
    for name, s in all_steps():
        if "actions/checkout@" in s.get("uses", ""):
            assert s["with"]["persist-credentials"] is False, name


def test_no_expressions_inside_run_scripts():
    for name, s in all_steps():
        if "run" in s:
            assert "${{" not in s["run"], f"{name}: {s.get('name')} expands an expression inside the script"


def test_api_keys_only_reach_the_assess_step():
    for secret in ("anthropic-api-key", "openrouter-api-key"):
        holders = [(name, s.get("name")) for name, s in all_steps() if secret in str(s.get("env", {}))]
        assert holders == [("assess", "change-intel assess")], secret


def test_merge_and_dependency_jobs_are_read_only_and_rules_only():
    for job in ("merge-check", "dependencies"):
        text = str(JOBS[job])
        assert "api-key" not in text and "--model" not in text, job
        assert all("checkout" not in s.get("uses", "") or s["with"]["persist-credentials"] is False
                   for s in steps(job))
    token_steps = [s.get("name") for s in steps("merge-check") if "github.token" in str(s.get("env", {}))]
    assert token_steps == ["Fetch the other open pull requests"]
    fetch = next(s for s in steps("merge-check") if s.get("name") == "Fetch the other open pull requests")["run"]
    assert "extraheader" in fetch and "config" not in fetch.replace("never into .git/config", "")
    assert "--test-cmd" in steps("merge-check")[-2]["run"]           # only the merge step runs PR code


def test_reports_feed_review_and_gate():
    hr = JOBS["human-review"]
    assert set(hr["needs"]) == {"assess", "merge-check", "dependencies"}
    for out in ("needs.assess.outputs.human_review", "needs.merge-check.outputs.review_required",
                "needs.dependencies.outputs.review_required"):
        assert out in hr["if"]
    gate = steps("gate")[-1]["run"]
    assert "--review-report \"merge check=results/change-intel-merge/merge.json\"" in gate
    assert "--review-report \"dependencies=results/change-intel-dependencies/dependencies.json\"" in gate
    assert "--require-job merge-check" in gate and "--require-job dependencies" in gate
    assert set(JOBS["comment"]["needs"]) == {"assess", "merge-check", "dependencies"}


def test_untrusted_pr_text_goes_through_env():
    text = WORKFLOW.read_text(encoding="utf-8")
    for field in ["pull_request.title", "pull_request.body", "head_ref"]:
        for line in text.splitlines():
            if field in line:
                assert re.match(r"\s+[A-Z_]+: \$\{\{", line), line


def test_baseline_never_waits_for_the_ai():
    assert JOBS["baseline"]["needs"] == "plan"
    assert "assess" not in str(JOBS["baseline"].get("if", ""))
    assert "baseline" in JOBS["plan"]["outputs"]


def test_engine_comes_from_a_trusted_ref():
    for name, s in all_steps():
        if s.get("name") == "Check out the engine (trusted ref)":
            assert "head" not in s["with"]["ref"], name
    plan = steps("plan")[0]["run"]
    assert 'ref="${IN_REF:-$tip}"' in plan


ENGINE_JOBS = ["plan", "baseline", "assess", "merge-check", "dependencies", "added-tests", "gate"]


def test_engine_image_replaces_every_engine_checkout():
    """engine-image: every job that checks out the engine takes it from the image instead, never both."""
    for job in ENGINE_JOBS:
        names = [s.get("name") for s in steps(job)]
        i = names.index("Check out the engine (trusted ref)")
        assert names[i + 1] == "Take the engine from the image (trusted)", job
        co, img = steps(job)[i], steps(job)[i + 1]
        assert "engine_image == ''" in co["if"] and "engine_image != ''" in img["if"], job
        assert co["if"].replace("== ''", "") == img["if"].replace("!= ''", ""), job
        run = img["run"]
        assert 'docker cp "$cid:/opt/change-intel/$p"' in run and ".venv" not in run.split("for p in")[1], job
        # some test runners `uv run --project` the copy: it must build, and pyproject.toml declares README.md
        assert "for p in ci policy rules src pyproject.toml uv.lock README.md; do" in run, job
        assert "docker pull" in run and "--password-stdin" in run and "docker logout" in run, job
        assert set(img["env"]) == {"IMAGE", "ENGINE_DIR", "REGISTRY_TOKEN", "ACTOR"}, job
        assert img["env"]["REGISTRY_TOKEN"] == "${{ secrets.engine-token }}", job
    assert sum(s.get("name") == "Take the engine from the image (trusted)" for _, s in all_steps()) == len(ENGINE_JOBS)


def test_engine_runs_inside_the_image_with_keys_only_in_assess():
    runs = {"assess": "change-intel assess", "merge-check": "change-intel merge-check",
            "dependencies": "change-intel reach (dependencies with advisories)"}
    for job, step_name in runs.items():
        s = next(x for x in steps(job) if x.get("name") == step_name)
        assert s["env"]["IMAGE"] == "${{ needs.plan.outputs.engine_image }}", job
        run = s["run"]
        assert "--engine-cmd" in run and 'if [ -n "$IMAGE" ]' in run, job
        # same paths inside the container: the scripts pass absolute paths and temp files
        assert "-v '$GITHUB_WORKSPACE:$GITHUB_WORKSPACE'" in run and "-v '$RUNNER_TEMP:$RUNNER_TEMP'" in run, job
        assert "-w '$PWD'" in run and 'export TMPDIR="$RUNNER_TEMP"' in run, job
        assert "-u $(id -u):$(id -g)" in run, job           # files it writes belong to the runner user
        has_keys = "-e OPENROUTER_API_KEY" in run or "-e ANTHROPIC_API_KEY" in run
        assert has_keys is (job == "assess"), job
        assert "--network host" not in run and "docker.sock" not in run, job


def test_dockerfile_is_pinned_slim_and_non_root():
    df = (CI_DIR.parent / "Dockerfile").read_text(encoding="utf-8")
    for image in re.findall(r"^ARG \w+_IMAGE=(\S+)", df, re.M):
        assert re.search(r"@sha256:[0-9a-f]{64}$", image), image
    stages = re.findall(r"^FROM (\S+) AS (\w+)", df, re.M)
    assert stages[-1] == ("engine", "default"), "a plain docker build must give the slim engine"
    engine = df.split("AS engine")[1].split("AS full")[0]
    assert "USER 10001" in engine and "COPY --from=uv " not in engine, "engine stage: non-root, no build tools"
    # Semgrep for the engine's AST rules comes from its own stage, pinned by ci/tools.lock.toml
    assert "COPY --from=semgrep /opt/tools /opt/tools" in engine and ":/opt/tools:" in engine
    sg = df.split("AS semgrep")[1].split("AS engine")[0]
    assert "install_tools.py --dest /opt/tools semgrep" in sg
    assert 'ENTRYPOINT ["change-intel"]' in engine
    ignore = (CI_DIR.parent / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "**" in ignore, "the build context is deny-by-default"
    allowed = {ln[1:].rstrip("/") for ln in ignore if ln.startswith("!")}
    assert allowed == {"pyproject.toml", "uv.lock", "README.md", "src", "rules", "policy", "ci"}, allowed


def test_change_checkouts_use_the_head_sha():
    for name, s in all_steps():
        if s.get("name") == "Check out the change":
            assert s["with"]["ref"] == "${{ needs.plan.outputs.head }}", name
            assert s["with"]["path"] == "target"


def test_gate_waits_for_everything():
    g = JOBS["gate"]
    assert set(g["needs"]) == {"plan", "baseline", "assess", "merge-check", "dependencies", "added-tests",
                               "human-review"}
    assert g["if"] == "always()"
    assert "gate.py" in steps("gate")[-1]["run"]


def test_human_review_uses_an_environment():
    hr = JOBS["human-review"]
    assert hr["environment"] == "${{ inputs.review-environment }}"
    assert hr["if"].startswith("!cancelled() && (needs.assess.outputs.human_review == 'true'")


def test_human_review_fails_without_a_recorded_approval():
    """An environment without Required reviewers lets the job start by itself: it must check the approval record."""
    run = steps("human-review")[0]["run"]
    assert "actions/runs/$RUN_ID/approvals" in run and '.state == "approved"' in run
    assert "env.ENV_NAME" in run and "$ENV.ENV_NAME" not in run and "exit 1" in run     # shellcheck SC2016
    assert "${{" not in run
    # the caller must grant what the job asks for, or GitHub refuses to start the workflow
    assert CALL["jobs"]["change-intel"]["permissions"] == {"contents": "read", "pull-requests": "write",
                                                          "actions": "read"}


def test_comment_only_on_same_repo_prs():
    cond = JOBS["comment"]["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in cond
    assert not any("checkout" in s.get("uses", "") for s in steps("comment")), "comment job must not run PR code"


def test_matrices_come_from_scripts():
    assert JOBS["baseline"]["strategy"]["matrix"] == "${{ fromJSON(needs.plan.outputs.baseline) }}"
    assert JOBS["added-tests"]["strategy"]["matrix"] == "${{ fromJSON(needs.assess.outputs.matrix) }}"
    assert JOBS["added-tests"]["strategy"]["fail-fast"] is False


def test_caller_passes_secrets_explicitly():
    job = CALL["jobs"]["change-intel"]
    assert job["uses"] == "./.github/workflows/change-intel.yml"
    assert job["secrets"] != "inherit"
    assert set(job["permissions"]) == {"contents", "pull-requests", "actions"}


# --- external linters ------------------------------------------------------------------------

def lint_repo(tmp_path: Path) -> Path:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    shutil.copy(WORKFLOW, wf / "change-intel.yml")
    shutil.copy(CALLER, wf / "security.yml")
    shutil.copy(SELF_TEST, wf / "change-intel-ci.yml")
    shutil.copy(CI_DIR / "github" / "change-intel-depfix.yml", wf / "change-intel-depfix.yml")
    shutil.copy(CI_DIR / "github" / "example-depfix-caller.yml", wf / "security-depfix.yml")
    shutil.copy(CI_DIR / "github" / "change-intel-nightly.yml", wf / "change-intel-nightly.yml")
    shutil.copy(CI_DIR / "github" / "example-nightly-caller.yml", wf / "security-nightly.yml")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=False)
    return tmp_path


@pytest.mark.skipif(shutil.which("actionlint") is None, reason="actionlint not installed")
def test_actionlint(tmp_path):
    repo = lint_repo(tmp_path)
    proc = subprocess.run(["actionlint", "-no-color"], cwd=repo, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.skipif(shutil.which("zizmor") is None, reason="zizmor not installed")
@pytest.mark.parametrize("persona", ["regular", "pedantic"])
def test_zizmor(tmp_path, persona):
    repo = lint_repo(tmp_path)
    env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN")}
    proc = subprocess.run(["zizmor", "--offline", "--persona", persona, "--format", "plain",
                           str(repo / ".github" / "workflows")], capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --- the plan job's shell script, run for real --------------------------------------------

FAKE_GH = b"""#!/usr/bin/env bash
[ -z "${FAKE_FAIL:-}" ] || exit 1
case "$*" in
  *repos/o/r/commits/ffff*) printf '%s\\n' "$FAKE_PARENTS" ;;
  *repos/o/r/compare/*) printf '%s\\n' "$FAKE_MB" ;;
  *) exit 1 ;;
esac
"""


@pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="needs bash")
@pytest.mark.parametrize("env,ok,expect", [
    # base = where the PR branched off; base_tip = the base branch now (merge commit's first parent)
    ({}, True, f"base={'d' * 40}\nbase_tip={'c' * 40}\nhead={'b' * 40}\nengine_repo=o/r\nengine_ref={'c' * 40}"),
    ({"IN_REPO": "owner/engine", "IN_REF": "v1.2"}, True, "engine_repo=owner/engine\nengine_ref=v1.2"),
    ({"EVENT_NAME": "push"}, False, "runs on pull_request"),
    ({"PR_HEAD": "main"}, False, "bad merge/head SHA"),
    ({"MERGE_SHA": "x"}, False, "bad merge/head SHA"),
    ({"FAKE_PARENTS": "c" * 40 + " " + "e" * 40}, False, "cannot read GitHub's merge commit"),  # another head
    ({"FAKE_PARENTS": "c" * 40}, False, "cannot read GitHub's merge commit"),                   # not a merge
    ({"FAKE_FAIL": "1"}, False, "cannot read GitHub's merge commit"),                           # API failed
    ({"FAKE_MB": "oops"}, False, "cannot find where this pull request branched off"),
    ({"IN_PATH": "../x"}, False, "bad engine-path"),
    ({"IN_REF": "main;id"}, False, "bad engine-ref"),
    ({"IN_REPO": "o/r x"}, False, "bad engine-repository"),
    # engine-image: only a digest names one engine (a tag can be moved after review)
    ({"IN_IMAGE": "ghcr.io/o/change-intel@sha256:" + "a" * 64}, True,
     "engine_image=ghcr.io/o/change-intel@sha256:" + "a" * 64),
    ({"IN_IMAGE": "ghcr.io/o/change-intel:v1@sha256:" + "a" * 64}, True, "engine_image=ghcr.io/o/change-intel:v1@sha256:"),
    ({"IN_IMAGE": "ghcr.io/o/change-intel:latest"}, False, "pinned by digest"),
    ({"IN_IMAGE": "ghcr.io/o/x@sha256:" + "a" * 63}, False, "pinned by digest"),
    ({"IN_IMAGE": "ghcr.io/o/x@sha256:" + "a" * 64 + ";id"}, False, "pinned by digest"),
    ({}, True, "engine_image=\n"),
])
def test_plan_script(tmp_path, env, ok, expect):
    """Found on the demo repository: the event's base.sha stays where the PR was opened, so the plan reads the
    base branch from GitHub's merge commit instead (gh is faked here)."""
    script = steps("plan")[0]["run"]
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "gh").write_bytes(FAKE_GH)
    (fake / "gh").chmod(0o755)
    out = tmp_path / "out"
    full = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ.get('PATH', '')}", "GITHUB_OUTPUT": str(out),
            "EVENT_NAME": "pull_request", "MERGE_SHA": "f" * 40, "PR_HEAD": "b" * 40, "REPO": "o/r",
            "IN_REPO": "", "IN_REF": "", "IN_PATH": "change-intel",
            "FAKE_PARENTS": "c" * 40 + " " + "b" * 40, "FAKE_MB": "d" * 40, **env}
    proc = subprocess.run(["bash", "-c", script], env=full, capture_output=True, text=True)
    assert (proc.returncode == 0) is ok, proc.stdout + proc.stderr
    assert expect in (out.read_text() if ok else proc.stdout)


def test_merge_check_uses_the_base_branch_now():
    assert JOBS["plan"]["outputs"]["base_tip"] == "${{ steps.refs.outputs.base_tip }}"
    step = next(s for s in steps("merge-check") if s.get("name") == "change-intel merge-check")
    assert step["env"]["BASE_TIP"] == "${{ needs.plan.outputs.base_tip }}"
    assert '--base-tip "$BASE_TIP"' in step["run"]
    plan = steps("plan")[0]
    assert "github.event.pull_request.base.sha" not in str(plan)        # stale: set when the PR was opened
    assert plan["env"]["MERGE_SHA"] == "${{ github.sha }}"
