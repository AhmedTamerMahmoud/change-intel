"""Code around a change (plan step 10): block finding, the match check, safe reading, and the agent's use of it."""

from __future__ import annotations

import json
import os

import pytest

from change_intel import engine as eng
from change_intel.change import Change
from change_intel.config import Settings
from change_intel.context import change_context, file_context, hunks_match
from change_intel.llm import FakeProvider

PY_FILE = """import os
from x import y

def view(req):
    user = req.user
    if not user or not user.is_admin:
        return deny()
    log(user)
    return render(doc)

def other():
    pass
"""
PY_DIFF = """diff --git a/app/views.py b/app/views.py
--- a/app/views.py
+++ b/app/views.py
@@ -5,4 +5,5 @@ def view(req):
     user = req.user
-    if not user:
+    if not user or not user.is_admin:
         return deny()
+    log(user)
     return render(doc)
"""


def _hunk(diff: str) -> str:
    return diff[diff.index("@@"):]


def test_python_block_and_imports():
    ctx = file_context(_hunk(PY_DIFF), PY_FILE)
    assert "    4  def view(req):" in ctx and "    9      return render(doc)" in ctx
    assert "    1  import os" in ctx and "def other" not in ctx


def test_js_block():
    js = 'import express from "express";\n\nrouter.get("/a", (req, res) => {\n  const id = req.params.id;\n' \
         '  if (!req.user) {\n    return res.sendStatus(401);\n  }\n  res.send(db.get(id));\n});\n\n' \
         'router.get("/b", (req, res) => res.send(1));\n'
    d = '@@ -5,3 +5,3 @@\n-  if (!req.session) {\n+  if (!req.user) {\n     return res.sendStatus(401);\n   }\n'
    ctx = file_context(d, js)
    assert 'router.get("/a"' in ctx and "});" in ctx and '"/b"' not in ctx


def test_mismatch_gives_no_context():
    """Another version of the file (lines moved): nothing is shown rather than the wrong code."""
    moved = "# header\n" + PY_FILE
    assert not hunks_match(_hunk(PY_DIFF), moved) and file_context(_hunk(PY_DIFF), moved) == ""


def test_delete_only_hunk_is_matched_on_context_lines():
    d = "@@ -5,4 +5,3 @@\n     user = req.user\n-    log(user)\n     if not user or not user.is_admin:\n"
    assert hunks_match(d, PY_FILE)
    assert not hunks_match(d, "\n\n" + PY_FILE)


def test_long_function_gets_a_window():
    body = "\n".join(f"    x{i} = {i}" for i in range(200))
    f = f"def big():\n{body}\n    return x0\n"
    lines = f.split("\n")
    no = 101
    d = f"@@ -{no},1 +{no},1 @@\n-    x99 = 0\n+{lines[no - 1]}\n"
    ctx = file_context(d, f)
    assert f"{no:>5}" in ctx and len(ctx.split("\n")) < 60


def _change(tmp_path, files: dict[str, str] | None = None) -> Change:
    c = Change.from_text(PY_DIFF, "x")
    if files is not None:
        root = tmp_path / "ctx"
        for p, t in files.items():
            (root / p).parent.mkdir(parents=True, exist_ok=True)
            (root / p).write_text(t, encoding="utf-8")
        c.context_dir = root
    return c


def test_change_context_reads_the_context_dir_and_caps(tmp_path):
    c = _change(tmp_path, {"app/views.py": PY_FILE})
    full = change_context(c, 6000)
    assert full.startswith("### app/views.py") and "def view" in full
    assert change_context(c, 0) == "" and len(change_context(c, 700)) <= 760


def test_context_dir_never_follows_symlinks_or_leaves_the_folder(tmp_path):
    secret = tmp_path / "secret.py"
    secret.write_text(PY_FILE, encoding="utf-8")
    c = _change(tmp_path, {})
    (c.context_dir / "app").mkdir(parents=True)
    try:
        os.symlink(secret, c.context_dir / "app" / "views.py")
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    assert c.read_context("app/views.py") is None and c.read_context("../secret.py") is None
    assert change_context(c, 6000) == ""


def test_the_model_gets_the_code_around_the_change_as_untrusted_data(tmp_path, monkeypatch):
    s = Settings()
    s.rules_dir = tmp_path / "no-rules"
    s.policy_file = tmp_path / "no-policy.toml"
    s.semgrep = False
    assert s.agent.context_chars == 0          # off by default (step 10.2: no gain on dev)
    s.agent.context_chars = 6000
    monkeypatch.setattr(eng, "collect", lambda change, rules, sg, *_: ([], []))
    answer = {"what_changed": "admin check added", "control_touched": "permission check", "change_type": "security_fix",
              "risk_level": "medium", "security_relevant": True, "categories": [], "explanation": "Adds a check."}
    fake = FakeProvider([{"text": json.dumps(answer)}])
    fake.direct = True
    c = _change(tmp_path, {"app/views.py": PY_FILE})
    eng.assess_change(c, "fake", s, provider=fake)
    sent = fake.requests[0]["messages"][0]["content"]
    assert "Code around the change" in sent and "    4  def view(req):" in sent
    block = sent[sent.index("Code around the change"):]
    assert "<untrusted>" in block.lower() or "<untrusted" in block.lower()
    # without a context dir and without a repository: no section
    fake2 = FakeProvider([{"text": json.dumps(answer)}])
    fake2.direct = True
    eng.assess_change(Change.from_text(PY_DIFF, "x"), "fake", s, provider=fake2)
    assert "Code around the change" not in fake2.requests[0]["messages"][0]["content"]


def test_signals_never_read_the_context_dir(tmp_path):
    """Rule signals and Semgrep read `repo`, never `context_dir`, so rules-only results cannot change."""
    c = _change(tmp_path, {"app/views.py": PY_FILE})
    assert c.repo is None and c.read_head("app/views.py") is None
