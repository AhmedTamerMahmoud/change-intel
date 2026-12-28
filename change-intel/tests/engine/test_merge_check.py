"""Merge logic-bug check. Real throw-away git repos; no network, no model."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from change_intel.cli import main as cli_main
from change_intel.merge_check import check_merge, render_markdown, render_text

ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def git(repo: Path, *args: str) -> str:
    import os
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env={**os.environ, **ENV})
    assert r.returncode == 0, r.stderr
    return r.stdout


def write(repo: Path, files: dict[str, str]) -> None:
    for p, t in files.items():
        f = repo / p
        f.parent.mkdir(parents=True, exist_ok=True)
        if t is not None:
            f.write_bytes(t.encode())   # LF on every OS


def make_repo(tmp_path: Path, base: dict[str, str], a: dict[str, str], b: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, base)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    for name, files in (("a", a), ("b", b)):
        git(repo, "checkout", "-q", "-b", name, "main")
        write(repo, files)
        for p, t in files.items():
            if t is None:
                (repo / p).unlink()
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", name)
    git(repo, "checkout", "-q", "main")
    return repo


def kinds(r: dict) -> set[str]:
    return {f["kind"] for f in r["findings"]}


def test_demo_csrf_scenario(tmp_path):
    """demo/m3: 08 puts @csrf_protect on every write route, 07 adds a POST route without it, 05 a GET route. No git
    conflict; merged, 07's route is the only unprotected write route. 05's read route is not a gap (methods)."""
    import os
    import shutil
    demo = Path(__file__).resolve().parents[2] / "demo"
    repo = tmp_path / "notes"
    shutil.copytree(demo / "app", repo, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "core.autocrlf", "false")      # the demo files and patches are LF on every OS
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    for branch, patch in (("csrf", "m3/08-csrf-rollout.patch"), ("dup", "m3/07-duplicate-note.patch"),
                          ("search", "patches/05-new-endpoint.patch")):
        git(repo, "checkout", "-q", "-b", branch, "main")
        git(repo, "am", "-q", "--keep-cr", str(demo / patch))
    git(repo, "checkout", "-q", "main")
    assert os.path.isdir(repo / ".git")
    r = check_merge(repo, "csrf", "dup")
    assert r["clean_merge"] is True
    gap = next(f for f in r["findings"] if f["kind"] == "control_gap")
    assert "duplicate_note" in gap["title"] and "csrf_protect" in gap["title"]
    assert "control_gap" not in kinds(check_merge(repo, "csrf", "search"))


BASE_UTIL = "def helper(a, b):\n    return a + b\n\n\ndef is_admin(user):\n    return user.get('admin')\n"


def test_signature_change_vs_new_call(tmp_path):
    repo = make_repo(
        tmp_path,
        {"util.py": BASE_UTIL, "app.py": "from util import helper\n\nprint(helper(1, 2))\n"},
        {"util.py": BASE_UTIL.replace("def helper(a, b):", "def helper(a, b, c):")},
        {"app.py": "from util import helper\n\nprint(helper(1, 2))\nprint(helper(3, 4))\n"},
    )
    r = check_merge(repo, "a", "b")
    assert r["clean_merge"] is True
    assert "signature_mismatch" in kinds(r)
    assert r["verdict"] == "block" and r["human_review"] is True
    assert r["required_tests"] == ["full_test_suite_on_merge_result"]
    assert "helper" in render_text(r) and "BLOCK" in render_markdown(r)


def test_compatible_signature_change_is_not_flagged(tmp_path):
    repo = make_repo(
        tmp_path,
        {"util.py": BASE_UTIL, "app.py": "from util import helper\n"},
        {"util.py": BASE_UTIL.replace("def helper(a, b):", "def helper(a, b, c=0):")},
        {"app.py": "from util import helper\n\nprint(helper(3, 4))\n"},
    )
    assert "signature_mismatch" not in kinds(check_merge(repo, "a", "b"))


def test_removed_security_helper_still_used(tmp_path):
    repo = make_repo(
        tmp_path,
        {"util.py": BASE_UTIL, "views.py": "x = 1\n"},
        {"util.py": "def helper(a, b):\n    return a + b\n"},
        {"views.py": "from util import is_admin\n\n\ndef panel(u):\n    return is_admin(u)\n"},
    )
    r = check_merge(repo, "a", "b")
    f = next(f for f in r["findings"] if f["kind"] == "removed_symbol_used")
    assert f["severity"] == "critical" and f.get("category") == "authorization"


def test_control_rollout_vs_new_route(tmp_path):
    routes = ('from flask import Flask\napp = Flask(__name__)\n\n\n@app.route("/a")\ndef a():\n    return "a"\n\n\n'
              '@app.route("/b")\ndef b():\n    return "b"\n')
    guarded = routes.replace('@app.route("/a")', '@app.route("/a")\n@login_required').replace(
        '@app.route("/b")', '@app.route("/b")\n@login_required')
    new_route = routes + '\n\n@app.route("/export")\ndef export():\n    return "all data"\n'
    repo = make_repo(tmp_path, {"app.py": routes}, {"app.py": guarded}, {"app.py": new_route})
    r = check_merge(repo, "a", "b")
    assert r["clean_merge"] is True
    f = next(f for f in r["findings"] if f["kind"] == "control_gap")
    assert "export" in f["title"] and "login_required" in f["title"]
    assert f["category"] == "authorization" and r["verdict"] == "block"


@pytest.mark.parametrize("new_route, flagged", [
    ('@app.get("/search")\ndef search():\n    return "r"\n', False),                       # a read: no CSRF check
    ('@app.post("/copy")\ndef copy():\n    return "c"\n', True),                        # a write without it
    ('@app.route("/both", methods=["GET", "POST"])\ndef both():\n    return "b"\n', True),
    ('@app.route("/plain")\ndef plain():\n    return "p"\n', True),                     # methods unknown: assume any
])
def test_control_gap_respects_http_methods(tmp_path, new_route, flagged):
    """Found on the demo repository: a CSRF check rolled out over the write routes flagged a new GET route."""
    routes = ('from flask import Flask\napp = Flask(__name__)\n\n\n@app.get("/n")\ndef read():\n    return "n"\n\n\n'
              '@app.post("/n")\ndef create():\n    return "c"\n\n\n@app.delete("/n")\ndef delete():\n    return "d"\n')
    guarded = routes.replace("def create", "@csrf_protect\ndef create").replace(
        "def delete", "@csrf_protect\ndef delete")
    repo = make_repo(tmp_path, {"app.py": routes}, {"app.py": guarded}, {"app.py": routes + "\n\n" + new_route})
    gaps = [f for f in check_merge(repo, "a", "b")["findings"] if f["kind"] == "control_gap"]
    assert bool(gaps) is flagged


def test_route_methods_parsing():
    from change_intel.merge_check import py_defs
    d = py_defs('@app.put("/x")\ndef a(): pass\n@bp.route("/y", methods=("post", "PATCH"))\ndef b(): pass\n'
                '@app.route("/z", methods=METHODS)\ndef c(): pass\n@app.route("/w")\ndef e(): pass\n'
                'def helper(): pass\n')
    assert d["a"]["methods"] == {"PUT"} and d["b"]["methods"] == {"POST", "PATCH"}
    assert d["c"]["methods"] is None and d["e"]["methods"] is None and d["helper"]["methods"] is None


def test_new_route_with_control_is_fine(tmp_path):
    routes = ('from flask import Flask\napp = Flask(__name__)\n\n\n@app.route("/a")\ndef a():\n    return "a"\n\n\n'
              '@app.route("/b")\ndef b():\n    return "b"\n')
    guarded = routes.replace('@app.route("/a")', '@app.route("/a")\n@login_required').replace(
        '@app.route("/b")', '@app.route("/b")\n@login_required')
    new_route = routes + '\n\n@app.route("/export")\n@login_required\ndef export():\n    return "x"\n'
    repo = make_repo(tmp_path, {"app.py": routes}, {"app.py": guarded}, {"app.py": new_route})
    assert "control_gap" not in kinds(check_merge(repo, "a", "b"))


def test_duplicate_definition(tmp_path):
    base = "def keep():\n    return 1\n\n\n# end\n"
    repo = make_repo(
        tmp_path, {"m.py": base},
        {"m.py": base.replace("# end", "def check_token(t):\n    return t == 'x'\n\n\n# end")},
        {"m.py": base + "\n\ndef check_token(t):\n    return True\n"},
    )
    r = check_merge(repo, "a", "b")
    f = next(f for f in r["findings"] if f["kind"] == "duplicate_definition")
    assert f["severity"] == "high" and "check_token" in f["title"]


def test_unrelated_changes_are_ok(tmp_path):
    repo = make_repo(tmp_path, {"x.py": "a = 1\n", "y.py": "b = 1\n"}, {"x.py": "a = 2\n"}, {"y.py": "b = 2\n"})
    r = check_merge(repo, "a", "b")
    assert r["clean_merge"] is True and r["findings"] == [] and r["verdict"] == "ok"
    assert r["required_tests"] == [] and r["risk_level"] == "none"


def test_conflict_is_reported_not_hidden(tmp_path):
    repo = make_repo(tmp_path, {"x.py": "a = 1\n"}, {"x.py": "a = 2\n"}, {"x.py": "a = 3\n"})
    r = check_merge(repo, "a", "b")
    assert r["clean_merge"] is False and r["conflicts"] == ["x.py"] and r["human_review"] is True
    assert r["verdict"] == "review"


def test_removed_js_export_used(tmp_path):
    repo = make_repo(
        tmp_path,
        {"lib.js": "export function checkAuth(r) { return true }\nexport function other() {}\n", "use.js": "// x\n"},
        {"lib.js": "export function other() {}\n"},
        {"use.js": "import { checkAuth } from './lib'\nfunction h(r){ return checkAuth(r) }\n"},
    )
    assert "removed_symbol_used" in kinds(check_merge(repo, "a", "b"))


def test_tests_fail_only_after_merge(tmp_path):
    check = ("import sys\nfrom pathlib import Path\n"
             "sys.exit(1 if Path('a.flag').exists() and Path('b.flag').exists() else 0)\n")
    repo = make_repo(tmp_path, {"check.py": check, "n.txt": "x\n"}, {"a.flag": "1\n"}, {"b.flag": "1\n"})
    r = check_merge(repo, "a", "b", test_cmd=f'"{sys.executable}" check.py')
    f = next(f for f in r["findings"] if f["kind"] == "tests_fail_after_merge")
    assert f["severity"] == "high" and r["tests"]["a"] == 0 and r["tests"]["b"] == 0 and r["tests"]["merged"] == 1


def test_cli_merge_check_writes_report_and_exit_code(tmp_path, capsys):
    repo = make_repo(
        tmp_path,
        {"util.py": BASE_UTIL, "views.py": "x = 1\n"},
        {"util.py": "def helper(a, b):\n    return a + b\n"},
        {"views.py": "from util import is_admin\n\n\ndef p(u):\n    return is_admin(u)\n"},
    )
    out = tmp_path / "mc.json"
    rc = cli_main(["merge-check", "--repo", str(repo), "--a", "a", "--b", "b", "--out", str(out),
                   "--summary", str(tmp_path / "mc.md"), "--fail-on", "high", "--text"])
    assert rc == 3 and out.exists() and (tmp_path / "mc.md").read_text().startswith("## Merge check")


def test_never_lowers_anything(tmp_path):
    """Hard rule: the check only adds findings; with no findings it asks for nothing and removes nothing."""
    repo = make_repo(tmp_path, {"x.py": "a = 1\n", "y.py": "b = 1\n"}, {"x.py": "a = 2\n"}, {"y.py": "b = 2\n"})
    r = check_merge(repo, "a", "b")
    assert set(r) >= {"findings", "required_tests", "risk_level", "verdict"}
    assert "baseline" not in r and r["required_tests"] == []


def test_constructor_signature_change(tmp_path):
    base = "class Client:\n    def __init__(self, url):\n        self.url = url\n"
    repo = make_repo(
        tmp_path, {"client.py": base, "use.py": "x = 1\n"},
        {"client.py": base.replace("(self, url)", "(self, url, token)")},
        {"use.py": "from client import Client\n\nc = Client('http://x')\n"},
    )
    f = next(f for f in check_merge(repo, "a", "b")["findings"] if f["kind"] == "signature_mismatch")
    assert "Client" in f["title"] and f["severity"] == "high"


def test_method_change_does_not_hit_a_same_named_function_call(tmp_path):
    """A changes Repo.save(self, x) -> (self, x, y). B calls a module function save(1): different thing."""
    repo = make_repo(
        tmp_path,
        {"repo.py": "class Repo:\n    def save(self, x):\n        pass\n", "u.py": "def save(x):\n    pass\n"},
        {"repo.py": "class Repo:\n    def save(self, x, y):\n        pass\n"},
        {"u.py": "def save(x):\n    pass\n\n\nsave(1)\n"},
    )
    assert "signature_mismatch" not in kinds(check_merge(repo, "a", "b"))


def test_ambiguous_method_name_is_downgraded(tmp_path):
    base = ("class Repo:\n    def save(self, x):\n        pass\n\n\n"
            "class Cache:\n    def save(self, x):\n        pass\n")
    repo = make_repo(
        tmp_path, {"m.py": base, "u.py": "x = 1\n"},
        {"m.py": base.replace("class Repo:\n    def save(self, x):", "class Repo:\n    def save(self, x, y):")},
        {"u.py": "def f(c):\n    c.save(1)\n"},
    )
    f = next(f for f in check_merge(repo, "a", "b")["findings"] if f["kind"] == "signature_mismatch")
    assert f["severity"] == "medium" and "more than once" in f["why"]


def test_call_that_was_already_wrong_is_not_a_merge_problem(tmp_path):
    repo = make_repo(
        tmp_path, {"util.py": BASE_UTIL, "app.py": "x = 1\n"},
        {"util.py": BASE_UTIL.replace("def helper(a, b):", "def helper(a, b, c):")},
        {"app.py": "from util import helper\n\nhelper(1, 2, 3, 4)\n"},
    )
    assert "signature_mismatch" not in kinds(check_merge(repo, "a", "b"))


def test_removed_name_as_local_variable_or_other_attribute_is_ignored(tmp_path):
    repo = make_repo(
        tmp_path, {"util.py": "def data():\n    return 1\n\n\ndef keep():\n    pass\n", "v.py": "x = 1\n"},
        {"util.py": "def keep():\n    pass\n"},
        {"v.py": "data = {'a': 1}\nrequest = object()\nprint(request.data)\n"},
    )
    assert "removed_symbol_used" not in kinds(check_merge(repo, "a", "b"))


def test_js_export_moved_or_reexported_is_not_removed(tmp_path):
    repo = make_repo(
        tmp_path,
        {"lib.js": "export function checkAuth(r) { return true }\n", "use.js": "// x\n"},
        {"lib.js": "function checkAuth(r) { return true }\nexport { checkAuth }\n"},
        {"use.js": "import { checkAuth } from './lib'\ncheckAuth(1)\n"},
    )
    assert "removed_symbol_used" not in kinds(check_merge(repo, "a", "b"))


def test_js_comment_mention_is_ignored(tmp_path):
    repo = make_repo(
        tmp_path,
        {"lib.js": "export function oldThing() {}\nexport function other() {}\n", "use.js": "// x\n"},
        {"lib.js": "export function other() {}\n"},
        {"use.js": "// oldThing was replaced\nother()\n"},
    )
    assert "removed_symbol_used" not in kinds(check_merge(repo, "a", "b"))


def test_unknown_ref_is_a_clean_error(tmp_path, capsys):
    repo = make_repo(tmp_path, {"x.py": "a = 1\n"}, {"x.py": "a = 2\n"}, {"y.py": "b = 1\n"})
    assert cli_main(["merge-check", "--repo", str(repo), "--a", "a", "--b", "nope"]) == 2
    assert "error" in capsys.readouterr().err


def _scripted_assess(monkeypatch, by_id: dict[str, dict]):
    """engine.assess_change replaced: change id ('a', 'b', 'merged') -> {risk, model_cats, signal_cats}."""
    import change_intel.engine as engine

    def fake(change, model="none", settings=None, provider=None):
        d = by_id[change.id]
        return ({"risk_level": d["risk"], "categories": [{"name": c} for c in d.get("model_cats", [])],
                 "signals": [{"category": c} for c in d.get("signal_cats", [])]}, {})
    monkeypatch.setattr(engine, "assess_change", fake)


def test_model_category_noise_is_not_emergent_risk(tmp_path, monkeypatch):
    """Live suite 19 Nov: a different model category list on the same risk fired on 15 of 135 clean / real pairs."""
    repo = make_repo(tmp_path, {"a.py": "x = 1\n", "b.py": "y = 1\n"}, {"a.py": "x = 2\n"}, {"b.py": "y = 2\n"})
    _scripted_assess(monkeypatch, {"a": {"risk": "medium", "model_cats": ["authorization"]},
                                   "b": {"risk": "none"},
                                   "merged": {"risk": "medium", "model_cats": ["authorization", "input_handling"]}})
    assert "emergent_risk" not in kinds(check_merge(repo, "a", "b"))


def test_new_signal_area_or_higher_risk_is_emergent_risk(tmp_path, monkeypatch):
    repo = make_repo(tmp_path, {"a.py": "x = 1\n", "b.py": "y = 1\n"}, {"a.py": "x = 2\n"}, {"b.py": "y = 2\n"})
    _scripted_assess(monkeypatch, {"a": {"risk": "low"}, "b": {"risk": "low"},
                                   "merged": {"risk": "low", "signal_cats": ["input_handling"]}})
    assert "emergent_risk" in kinds(check_merge(repo, "a", "b"))
    _scripted_assess(monkeypatch, {"a": {"risk": "low"}, "b": {"risk": "low"}, "merged": {"risk": "high"}})
    r = check_merge(repo, "a", "b")
    assert "emergent_risk" in kinds(r) and r["verdict"] == "block"


# =========================================================================== present state (plan step 21.1)

APP = '''from flask import Flask
app = Flask(__name__)


def login_required(f):
    return f


def csrf_protect(f):
    return f


def note_or_404(i):
    return {"id": i}


@app.post("/login")
def login():
    return "ok"


@app.post("/notes")
@login_required
def create():
    return note_or_404(1)


@app.put("/notes/<int:i>")
@login_required
def update(i):
    return note_or_404(i)
'''
A_APP = (APP.replace("def note_or_404(", "def owned_note_or_404(").replace("return note_or_404(", "return owned_note_or_404(")
         .replace('@login_required\ndef create', '@login_required\n@csrf_protect\ndef create')
         .replace('@login_required\ndef update', '@login_required\n@csrf_protect\ndef update'))
B_ROUTE = '''

@app.post("/notes/<int:i>/copy")
@login_required
def copy(i):
    return note_or_404(i)
'''


def _after_a_merged(tmp_path: Path, how: str) -> Path:
    """A (rename + CSRF on write routes) merged into main; B (a new route using the old name) updated from main."""
    repo = make_repo(tmp_path, {"app.py": APP}, {"app.py": A_APP}, {"app.py": APP.replace('return "ok"\n', 'return "ok"\n' + B_ROUTE, 1)})
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-edit", "a")
    git(repo, "checkout", "-q", "b")
    if how == "merge":
        r = subprocess.run(["git", "-C", str(repo), "merge", "--no-edit", "-q", "main"], capture_output=True, text=True,
                           env={**__import__("os").environ, **ENV})
        assert r.returncode == 0, r.stderr
    else:
        git(repo, "rebase", "-q", "main")
    return repo


@pytest.mark.parametrize("how", ["merge", "rebase"])
def test_present_state_catches_what_the_moved_base_hides(tmp_path, how):
    repo = _after_a_merged(tmp_path, how)
    assert check_merge(repo, "main", "b")["verdict"] == "ok"                 # A-vs-B sees nothing any more
    r = check_merge(repo, "main", "b", present_state=True)
    kinds = {f["kind"]: f for f in r["findings"]}
    assert "note_or_404" in kinds["stale_reference"]["title"]
    assert "csrf_protect" in kinds["control_gap"]["title"] and "copy" in kinds["control_gap"]["title"]
    assert r["verdict"] == "block"


def test_present_state_is_quiet_on_a_correct_branch(tmp_path):
    good = B_ROUTE.replace("@login_required\ndef copy", "@login_required\n@csrf_protect\ndef copy").replace(
        "return note_or_404(", "return owned_note_or_404(")
    repo = make_repo(tmp_path, {"app.py": A_APP}, {"README.md": "x\n"}, {"app.py": A_APP.replace('return "ok"\n', 'return "ok"\n' + good, 1)})
    assert check_merge(repo, "a", "b", present_state=True)["findings"] == []


def test_a_public_route_like_login_is_not_a_gap(tmp_path):
    """Write routes without the shared control (login, logout) keep the plain rule from firing."""
    new = '\n\n@app.post("/logout")\ndef logout():\n    return "bye"\n'
    repo = make_repo(tmp_path, {"app.py": A_APP}, {"README.md": "x\n"}, {"app.py": A_APP.replace('return "ok"\n', 'return "ok"\n' + new, 1)})
    assert check_merge(repo, "a", "b", present_state=True)["findings"] == []


def test_undefined_names_is_conservative():
    from change_intel.merge_check import undefined_names
    src = ("import os\nfrom m import *\n")
    assert undefined_names(src + "x = y\n", {3}) == []                     # star import: unknown, skipped
    src = "import os\n\ndef f(a, *k, **kw):\n    b = [c for c in a]\n    try:\n        pass\n    except E as e:\n        g(e)\n    return len(b), os, a, k, kw, print, __name__, missing\n"
    assert undefined_names(src, set(range(1, 12))) == [(7, "E"), (8, "g"), (9, "missing")]
    assert undefined_names("def broken(:\n", {1}) == []


def test_js_import_of_a_type_or_interface_is_not_stale(tmp_path):
    """JN09 of the M3 suite: `export interface User` counts as an export."""
    access = "export interface User { id: string }\nexport type Role = string\nexport function canEdit(u: User) { return !!u }\n"
    repo = make_repo(tmp_path, {"src/access.ts": access, "src/x.ts": "x\n"}, {"README.md": "x\n"},
                     {"src/x.ts": 'import { canEdit, User, type Role } from "./access";\nexport const f = (u: User) => canEdit(u)\n'})
    assert check_merge(repo, "a", "b", present_state=True)["findings"] == []


def test_js_import_of_a_removed_export(tmp_path):
    repo = make_repo(tmp_path, {"src/util.js": "export function getNote(id) { return id }\n", "src/app.js": "x\n"},
                     {"src/util.js": "export function getOwnedNote(id) { return id }\n"},
                     {"src/app.js": "import { getNote } from './util'\nexport const copy = (i) => getNote(i)\n"})
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-edit", "a")
    git(repo, "checkout", "-q", "b")
    git(repo, "rebase", "-q", "main")
    r = check_merge(repo, "main", "b", present_state=True)
    assert any(f["kind"] == "stale_reference" and "getNote" in f["title"] for f in r["findings"])
