"""The assessment says whether the Semgrep (AST) rules ran (`ast_rules`)."""

from __future__ import annotations

from pathlib import Path

from change_intel import signals
from change_intel.change import Change
from change_intel.config import load_settings
from change_intel.engine import assess_change

DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,1 +1,2 @@
 x = 1
+y = 2
"""


def state(monkeypatch, *, installed=True, repo=True, use=True, notes=(), rules_dir=None):
    monkeypatch.setattr(signals.shutil, "which", lambda name: "/bin/semgrep" if installed else None)
    change = Change.from_text(DIFF, "c")
    if repo:
        change.repo = Path(".")
    return signals.ast_rules_state(change, rules_dir or load_settings().rules_dir, use, list(notes))


def test_states(monkeypatch, tmp_path):
    assert state(monkeypatch) == "ran"
    assert state(monkeypatch, use=False) == "off"
    assert state(monkeypatch, installed=False) == "not installed"
    assert state(monkeypatch, repo=False) == "no repository checkout"
    assert state(monkeypatch, rules_dir=tmp_path) == "rules not found"
    assert state(monkeypatch, notes=["semgrep failed: exit 2: boom"]) == "failed"


def test_assessment_carries_ast_rules():
    a, _meta = assess_change(Change.from_text(DIFF, "c"), "none")
    assert a["ast_rules"] in ("no repository checkout", "not installed")   # a diff alone: Semgrep needs the files
