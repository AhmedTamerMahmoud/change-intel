""".github/workflows/plan-check.yml: every PR names its step of docs/accuracy-plan.md (or says it is outside it)."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from conftest import CI_DIR

yaml = pytest.importorskip("yaml")
REPO = CI_DIR.parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "plan-check.yml"
TEMPLATE = REPO / ".github" / "pull_request_template.md"
WF = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
STEP = WF["jobs"]["plan"]["steps"][0]


def test_reads_only_the_description_with_no_permissions():
    assert WF["permissions"] == {} and WF["jobs"]["plan"]["permissions"] == {}
    assert WF[True]["pull_request"]["types"] == ["opened", "edited", "synchronize", "reopened", "ready_for_review"]
    assert STEP["env"] == {"BODY": "${{ github.event.pull_request.body }}"}
    assert "${{" not in STEP["run"] and "uses" not in str(WF["jobs"])          # no checkout, no expression in run


def test_template_and_plan_exist():
    assert (REPO / "docs" / "accuracy-plan.md").is_file()
    text = TEMPLATE.read_text(encoding="utf-8")
    assert "Plan step:" in text and "docs/accuracy-plan.md" in text


@pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="needs bash")
@pytest.mark.parametrize("body,ok", [
    ("Plan step: 2.1", True),
    ("## Plan step\n\nplan step: 1\n", True),
    ("**Plan step:** 3.4\r\n\r\nmore", True),
    ("Plan step: 4.1, also touches 2.2", True),
    ("Plan step: none (CI plumbing for the demo repo)", True),
    ("", False),
    ("Plan step:", False),                       # the empty template line
    ("Plan step: <e.g. 2.1>", False),
    ("Plan step: 0.1", False),                   # no step 0 (steps are numbered from 1)
    ("Plan step: none", False),                  # outside the plan, but no reason
    ("this fixes plan step: 2.1 somewhere in a sentence", False),
])
def test_plan_step_line(body, ok):
    env = {**os.environ, "BODY": body}
    proc = subprocess.run(["bash", "-c", STEP["run"]], env=env, capture_output=True, text=True)
    assert (proc.returncode == 0) is ok, proc.stdout + proc.stderr


@pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="needs bash")
def test_the_unfilled_template_fails():
    env = {**os.environ, "BODY": TEMPLATE.read_text(encoding="utf-8")}
    proc = subprocess.run(["bash", "-c", STEP["run"]], env=env, capture_output=True, text=True)
    assert proc.returncode == 1 and "docs/accuracy-plan.md" in proc.stdout
