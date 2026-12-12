"""Plan step 16: the AST rules read the best available file (16.1) and confirm or leave unconfirmed the text hits
they are paired with (16.2)."""

from __future__ import annotations

import json
import subprocess as sp
from pathlib import Path

from change_intel import signals
from change_intel.change import Change

RULES = Path(__file__).resolve().parents[2] / "rules"

NEW_FILE = """diff --git a/app.py b/app.py
new file mode 100644
--- /dev/null
+++ b/app.py
@@ -0,0 +1,2 @@
+import yaml
+data = yaml.load(blob)
"""

MODIFIED = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,1 +1,2 @@
 import yaml
+data = yaml.load(blob)
"""


def content(id_="txt-rule", file="app.py", risk="high"):
    return {"source": "content", "id": id_, "file": file, "line": 2, "message": "m", "category": "input_handling",
            "min_risk": risk}


def semgrep(id_="sg-twin", file="app.py", risk="high"):
    return {"source": "semgrep", "id": id_, "file": file, "line": 2, "message": "m", "category": "input_handling",
            "min_risk": risk}


# ---------------------------------------------------------------- 16.1: which file the AST rules read

def test_a_wholly_added_file_is_rebuilt_from_the_diff():
    c = Change.from_text(NEW_FILE)
    assert c.ast_source(c.files[0]) == "import yaml\ndata = yaml.load(blob)\n"


def test_a_modified_file_without_repo_or_context_has_no_source():
    c = Change.from_text(MODIFIED)
    assert c.ast_source(c.files[0]) is None
    assert signals.semgrep_skip(c, RULES) in ("semgrep skipped (no repository checkout)", "semgrep not installed")


def test_the_fetched_context_is_used_when_there_is_no_repository(tmp_path):
    (tmp_path / "app.py").write_text("import yaml\ndata = yaml.load(blob)\n", encoding="utf-8")
    c = Change.from_text(MODIFIED)
    c.context_dir = tmp_path
    assert c.ast_source(c.files[0]).startswith("import yaml")


# ---------------------------------------------------------------- 16.2: pairing

def test_a_twin_in_the_same_file_confirms():
    sigs = [content()]
    signals.pair_with_ast(sigs, [semgrep()], {"app.py"}, {"txt-rule": ["sg-twin"]})
    assert sigs[0]["ast_confirmed"] == "sg-twin" and "ast_unconfirmed" not in sigs[0]
    assert signals.floor(sigs) == "high"


def test_no_twin_in_a_parsed_file_leaves_it_unconfirmed():
    sigs = [content()]
    signals.pair_with_ast(sigs, [], {"app.py"}, {"txt-rule": ["sg-twin"]})
    assert sigs[0]["ast_unconfirmed"] is True and sigs[0]["hint"] is True
    assert signals.floor(sigs) == "none"                   # keeps its tests and area, not the floor


def test_a_file_semgrep_did_not_parse_keeps_the_text_hit():
    sigs = [content()]
    signals.pair_with_ast(sigs, [], set(), {"txt-rule": ["sg-twin"]})
    assert "ast_unconfirmed" not in sigs[0] and signals.floor(sigs) == "high"


def test_a_twin_in_another_file_does_not_confirm():
    sigs = [content()]
    signals.pair_with_ast(sigs, [semgrep(file="other.py")], {"app.py"}, {"txt-rule": ["sg-twin"]})
    assert sigs[0].get("ast_unconfirmed") is True


def test_unpaired_and_path_rules_are_untouched():
    path_sig = {**content(), "source": "path"}
    sigs = [content(id_="lonely"), path_sig]
    signals.pair_with_ast(sigs, [], {"app.py"}, {"txt-rule": ["sg-twin"]})
    assert not any(s.get("ast_unconfirmed") for s in sigs)


def test_an_unconfirmed_hit_does_not_lower_another_signal():
    sigs = [content(), content(id_="other", risk="medium")]
    signals.pair_with_ast(sigs, [], {"app.py"}, {"txt-rule": ["sg-twin"]})
    assert signals.floor(sigs) == "medium"


# ---------------------------------------------------------------- which files count as parsed

def _run_semgrep(monkeypatch, tmp_path, diff, payload):
    monkeypatch.setattr(signals.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(signals.subprocess, "run",
                        lambda cmd, **kw: sp.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr=""))
    c = Change.from_text(diff)
    parsed: set[str] = set()
    signals.semgrep_signals(c, RULES, parsed=parsed)
    return parsed


def test_parsed_files_come_from_the_scan(monkeypatch, tmp_path):
    assert _run_semgrep(monkeypatch, tmp_path, NEW_FILE, {"results": [], "paths": {"scanned": ["app.py"]}}) == {"app.py"}


def test_a_file_with_a_semgrep_error_is_not_parsed(monkeypatch, tmp_path):
    payload = {"results": [], "paths": {"scanned": ["app.py"]},
               "errors": [{"path": "app.py", "type": ["PartialParsing", []], "level": "warn"}]}
    assert _run_semgrep(monkeypatch, tmp_path, NEW_FILE, payload) == set()


def test_an_error_without_a_file_trusts_no_file(monkeypatch, tmp_path):
    payload = {"results": [], "paths": {"scanned": ["app.py"]}, "errors": [{"type": "Timeout", "level": "error"}]}
    assert _run_semgrep(monkeypatch, tmp_path, NEW_FILE, payload) == set()


def test_python_that_does_not_parse_is_never_parsed(monkeypatch, tmp_path):
    broken = NEW_FILE.replace("+data = yaml.load(blob)", "+def broken(:")
    assert _run_semgrep(monkeypatch, tmp_path, broken, {"results": [], "paths": {"scanned": ["app.py"]}}) == set()


# ---------------------------------------------------------------- the pairs file

def test_every_pair_names_real_rules():
    """rules/ast_twins.toml: each text rule exists and looks at added lines (Semgrep sees only the new file), and
    each AST twin exists in rules/semgrep/."""
    mod, rules = signals._load(RULES)
    content_rules = {r.id: r for r in rules.content_rules}
    sg_ids = set()
    for f in (RULES / "semgrep").glob("*.yml"):
        for ln in f.read_text(encoding="utf-8").splitlines():
            if ln.strip().startswith("- id:"):
                sg_ids.add(ln.split(":", 1)[1].strip())
    for text_id, twins in signals.load_twins(RULES).items():
        assert text_id in content_rules, text_id
        assert content_rules[text_id].on == "added", text_id
        assert twins and set(twins) <= sg_ids, (text_id, twins)


def test_test_files_are_not_given_to_semgrep(monkeypatch):
    """The text rules' default excludes apply to the AST rules too (dev benchmark, 9 Dec: two benign test-file
    changes became false alarms)."""
    seen = {}
    monkeypatch.setattr(signals.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(signals.subprocess, "run", lambda cmd, **kw: seen.setdefault("cmd", cmd) and
                        sp.CompletedProcess(cmd, 0, stdout='{"results": []}', stderr=""))
    diff = NEW_FILE.replace("app.py", "tests/test_app.py")
    signals.semgrep_signals(Change.from_text(diff), RULES)
    assert "cmd" not in seen                       # nothing left to scan


def _pairing_calls(monkeypatch, **kw) -> list:
    calls: list = []

    def fake_semgrep(change, rules_dir, timeout=300, parsed=None):
        if parsed is not None:
            parsed.add("app.py")
        return [], None

    monkeypatch.setattr(signals, "semgrep_signals", fake_semgrep)
    monkeypatch.setattr(signals, "pair_with_ast", lambda *a: calls.append(a))
    signals.collect(Change.from_text(MODIFIED), RULES, True, **kw)
    return calls


def test_pairing_is_off_by_default(monkeypatch):
    """Agreed 9 Dec: 16.2 ships off (`ast_pairing = false`) until measured on new code; text hits count in full."""
    from change_intel.config import Settings
    assert Settings().ast_pairing is False
    assert _pairing_calls(monkeypatch) == []


def test_pairing_runs_when_switched_on(monkeypatch):
    assert len(_pairing_calls(monkeypatch, ast_pairing=True)) == 1
