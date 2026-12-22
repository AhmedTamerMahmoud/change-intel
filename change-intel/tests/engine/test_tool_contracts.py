"""Tool contracts (plan step 22.2): when a tool could report something new, and when it is safe to say it could not."""

import sys
from pathlib import Path

import pytest

from change_intel import tool_contracts as tc

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmark" / "oracle"))
import make_contracts as mk  # noqa: E402

# Our own small rules: the contract of the public rules is generated on demand and not kept in the repository.
RULES = [
    {"id": "own-sql", "languages": ["python"], "pattern-either": [{"pattern": '$DB.execute("..." + $X)'},
                                                                  {"pattern": '$DB.execute("..." % $X)'}]},
    {"id": "own-md5", "languages": ["python"], "pattern": 'hashlib.new("md5", ...)'},
    {"id": "own-command", "languages": ["python"], "mode": "taint", "pattern-sources": [{"pattern": "flask.request.$W"}],
     "pattern-sinks": [{"pattern": "os.system(...)"}]},
    {"id": "own-select", "languages": ["js"], "patterns": [
        {"pattern": "$DB.query($SQL)"}, {"metavariable-regex": {"metavariable": "$SQL", "regex": r"^\s*(?i)(select|delete)\b.*"}}]},
    {"id": "own-html", "languages": ["js"], "pattern": "$X.html(...)"},
]
SEMGREP = tc.Contract("semgrep", "test", (".py", ".js"), [mk.semgrep_rule(r) for r in RULES], constants=True)


def ask(tool, old, new, path="app/views.py"):
    return tc.could_report(SEMGREP if tool == "semgrep" else tc.load(tool), [(path, old, new)])


BASE = '''import subprocess
import yaml

LOADER = yaml.SafeLoader


def label(note):
    title = note.title
    return title.strip()


def run(cmd):
    args = ["ls", cmd]
    return subprocess.run(args)


def parse(text):
    return yaml.load(text, Loader=LOADER)
'''


@pytest.mark.parametrize("old,new", [
    ("title = note.title", "heading = note.title"),
    ("title = note.title", "title = note.title  # shown to the user"),
    ("title = note.title", "title  =  note.title"),
])
def test_harmless_edits_do_not_need_bandit(old, new):
    changed = BASE.replace(old, new).replace("return title.strip()", "return heading.strip()" if "heading" in new else "return title.strip()")
    a = ask("bandit", BASE, changed)
    assert not a.run, a.reasons


@pytest.mark.parametrize("old,new,rule", [
    ('return title.strip()', 'return eval(title)', "B307"),
    ('args = ["ls", cmd]', 'args = cmd', "B603"),                       # the call itself is unchanged, its input is not
    ('LOADER = yaml.SafeLoader', 'LOADER = yaml.FullLoader', "B506"),   # a module-level value another function uses
    ('title = note.title', 'password = "hunter2"', "B105"),
    ('title = note.title', 'title = "SELECT a FROM t WHERE x=" + note.title', "B608"),
])
def test_edits_that_can_add_a_finding_run_bandit(old, new, rule):
    a = ask("bandit", BASE, BASE.replace(old, new))
    assert a.run and rule in a.rules


def test_unknown_things_always_run():
    assert ask("bandit", BASE, BASE + "def broken(:\n").run                                 # does not parse
    assert ask("bandit", BASE, "\0").run                                                     # cannot be read
    assert ask("bandit", "x = f()  # nosec\n", "x = f()\n").run                              # a finding is unhidden
    assert tc.could_report(tc.load("bandit"), [("pyproject.toml", "a", "b")]).run            # may hold its settings
    assert tc.could_report(SEMGREP, [(".semgrepignore", "a", "b")]).run
    assert tc.could_report(tc.load("bandit"), [(".github/workflows/security.yml", "a", "b")]).run
    assert tc.could_report(tc.load("bandit"), [("requirements-dev.txt", "bandit==1.9.3\n", "bandit==1.9.4\n")]).run
    assert not tc.could_report(tc.load("bandit"), [("requirements-dev.txt", "flask==3.1.2\n", "flask==3.1.3\n")]).run
    assert tc.load("no-such-tool") is None


def test_files_the_tool_does_not_read_and_deletions():
    assert not ask("bandit", "a", "b", "README.md").run
    assert not ask("bandit", BASE, None).run
    assert ask("bandit", None, "import pickle\n").run                                        # a new file is all new


def test_a_removed_line_is_looked_at_with_what_used_it():
    old = "import subprocess\n\n\ndef go(cmd):\n    cmd = ['ls']\n    return subprocess.run(cmd, shell=True)\n"
    assert ask("bandit", old, old.replace("    cmd = ['ls']\n", "")).run


def test_a_changed_condition_counts_for_the_whole_function():
    old = "import subprocess\n\n\ndef go(cmd, ok):\n    if not ok:\n        return None\n    return subprocess.run(cmd)\n"
    assert ask("bandit", old, old.replace("if not ok:", "if ok is None:")).run


def test_semgrep_follows_a_changed_source_to_its_sink():
    old = ("from flask import request\nimport os\n\n\ndef view():\n    name = 'x'\n    path = 'ls ' + name\n"
           "    return os.system(path)\n")
    assert ask("semgrep", old, old.replace("'x'", "request.args['n']")).rules == {"own-command"}


def test_semgrep_looks_through_a_constant_the_change_did_not_touch():
    old = "import hashlib\n\n\ndef digest(data):\n    name = 'md5'\n    size = 1\n    return size\n"
    a = ask("semgrep", old, old.replace("return size", "return hashlib.new(name, data)"))
    assert a.run and "own-md5" in a.rules


def test_semgrep_f_string_counts_as_string_building():
    old = "def setup(connection, schema):\n    return None\n"
    for line in ("connection.execute(f'set search_path to \"{schema}\"')", "connection.execute('set x to %s' % schema)"):
        assert "own-sql" in ask("semgrep", old, old.replace("return None", line)).rules, line


def test_an_import_inside_the_function_counts():
    old = "def serve(cmd):\n    from subprocess import Popen\n    return None\n"
    assert "B603" in ask("bandit", old, old.replace("return None", "return Popen(cmd)")).rules


def test_semgrep_calls_and_strings_in_js():
    old = "function show(db, el, card) {\n  const a = 1\n  return a\n}\n"
    js = lambda line: ask("semgrep", old, old.replace("const a = 1", line), "src/show.js").rules  # noqa: E731
    assert js("const a = db.query('SELECT x FROM t')") == {"own-select"}
    assert js("const a = html`<b>${card}</b>`") == {"own-html"}
    assert js("const html = 1") == set()
    assert js("const a = 2") == set()


def test_every_bandit_rule_has_a_usable_condition():
    c = tc.load("bandit")
    assert c.version and len(c.rules) > 50
    for r in c.rules:
        tc.holds(r["at"], set(), "")                                                         # well formed, regexes compile
