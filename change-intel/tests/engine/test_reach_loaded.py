"""What the dependency check can prove beyond names (plan step 26.5): modules the project never loads, Jinja filters no
template uses, Express handlers. "Not affected" needs a proof; any doubt keeps the old answer."""

import pytest

from change_intel import fixsym as F
from change_intel import reachability as R

PKG = {"pkg/__init__.py": "from .core import run\n", "pkg/core.py": "def run():\n    from . import helper\n",
       "pkg/helper.py": "X = 1\n", "pkg/danger.py": "from .core import run\n", "pkg/plugins/__init__.py": "", "pkg/plugins/a.py": "Y = 2\n"}


def test_only_what_an_import_can_load_counts_even_inside_functions():
    g = F.import_graph(PKG, ["pkg"])
    assert F.loaded(g, {"pkg"}) == {"pkg", "pkg.core", "pkg.helper"}
    assert "pkg.core" in F.loaded(g, {"pkg.danger.run"})        # a name inside a module loads the module and its parents


@pytest.mark.parametrize("text", ["import importlib\ndef f(n):\n    return importlib.import_module('.' + n, __package__)\n",
                                  "import importlib\ndef f(n):\n    return importlib.import_module(f'pkg.plugins.{n}')\n",
                                  "import importlib, pkgutil\ndef f(p):\n    for m in pkgutil.iter_modules(p):\n        importlib.import_module(m.name)\n",
                                  "def broken(:\n"])
def test_a_package_that_builds_its_own_module_names_may_load_everything(text):
    g = F.import_graph({**PKG, "pkg/core.py": text}, ["pkg"])
    assert "pkg.danger" in F.loaded(g, {"pkg"})


def test_a_module_named_in_a_string_counts_and_a_callers_name_does_not():
    named = F.import_graph({**PKG, "pkg/core.py": "BACKEND = 'pkg.danger.run'\n"}, ["pkg"])
    caller = F.import_graph({**PKG, "pkg/core.py": "def load(name):\n    return __import__(name)\n"}, ["pkg"])
    assert "pkg.danger" in F.loaded(named, {"pkg"}) and "pkg.danger" not in F.loaded(caller, {"pkg"})


ADV = {"id": "G-1", "aliases": [], "summary": "", "details": "", "severity": None, "fixed": [], "symbols": []}


def _fix(**kw):
    base = dict(names={"run", "danger"}, changed=["pkg/danger.py:danger"], complete=True, files=["pkg.danger"], imports=F.import_graph(PKG, ["pkg"]))
    return F.FixResult(**{**base, **kw})


def _project(tmp_path, files):
    for k, v in files.items():
        (tmp_path / k).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / k).write_text(v, encoding="utf-8")
    return tmp_path, list(files)


def _verdict(tmp_path, files, fix):
    root, names = _project(tmp_path, files)
    uses = R.project_uses(root, names, "pkg", "pypi")
    return R.assess_advisory(ADV, uses, ["pkg"], fix=fix, named=R.named_modules(root, names, ["pkg"]))


def test_a_module_nothing_loads_is_not_affected_and_says_why(tmp_path):
    a = _verdict(tmp_path, {"app.py": "import pkg\npkg.run()\n"}, _fix())
    assert a["verdict"] == "imported_not_affected" and "pkg.danger" in a["note"] and a["sites"] == []


@pytest.mark.parametrize("extra", [{"app.py": "import pkg\nfrom pkg import danger\npkg.run()\n"},
                                   {"settings.toml": "backend = 'pkg.danger.Backend'\n"}])
def test_an_import_or_a_setting_that_names_it_keeps_reachable(tmp_path, extra):
    assert _verdict(tmp_path, {"app.py": "import pkg\npkg.run()\n", **extra}, _fix())["verdict"] == "reachable"


def test_unknown_changed_files_prove_nothing(tmp_path):
    assert _verdict(tmp_path, {"app.py": "import pkg\npkg.run()\n"}, _fix(files=[]))["verdict"] == "reachable"


def test_only_tests_load_it(tmp_path):
    a = _verdict(tmp_path, {"app.py": "import pkg\npkg.run()\n", "tests/test_a.py": "from pkg.danger import danger\ndanger()\n"}, _fix())
    assert a["verdict"] == "test_only"


JINJA = "from jinja2 import Environment, FileSystemLoader\nENV = Environment(loader=FileSystemLoader('t'))\n"


def _jinja(tmp_path, files):
    root, names = _project(tmp_path, files)
    uses = R.project_uses(root, names, "jinja2", "pypi")
    fix = F.FixResult(names={"do_xmlattr", "Environment"}, complete=True, files=["jinja2.filters"], filters={"xmlattr"},
                      imports={"jinja2": {"jinja2.filters"}, "jinja2.filters": set()})
    return R.assess_advisory(ADV, uses, ["jinja2"], fix=fix, dynamic_templates=R._dynamic_templates(root, names), named=[])


def test_a_flask_template_with_the_filter_is_reachable_though_jinja_is_never_imported(tmp_path):
    a = _jinja(tmp_path, {"app.py": "from flask import Flask\n", "templates/x.html": "<p>\n<i {{ a | xmlattr }}></i>\n"})
    assert a["verdict"] == "reachable" and [(s["file"], s["line"]) for s in a["sites"]] == [("templates/x.html", 2)]


def test_own_templates_without_the_filter_are_not_affected(tmp_path):
    a = _jinja(tmp_path, {"app.py": JINJA, "t/x.html": "{{ a|title }} xmlattr {# |xmlattr #}\n"})
    assert a["verdict"] == "imported_not_affected" and "|xmlattr" in a["note"]


@pytest.mark.parametrize("code", ["ENV.from_string(src).render()\n", "from jinja2 import Template\nTemplate(src)\n",
                                  "from jinja2 import DictLoader\nX = DictLoader(d)\n"])
def test_a_template_we_cannot_read_keeps_reachable(tmp_path, code):
    assert _jinja(tmp_path, {"app.py": JINJA + code})["verdict"] == "reachable"


def test_django_templates_are_not_jinja_templates(tmp_path):
    root, names = _project(tmp_path, {"app.py": "import django\n", "t/x.html": "{{ a|urlize }}\n"})
    assert R.template_uses(root, names) == []


def test_express_handlers_are_uses_only_where_express_is_imported(tmp_path):
    root, names = _project(tmp_path, {
        "a.js": "const express = require('express');\nconst app = express();\napp.get('/', (req, res) => res.status(302).redirect(req.query.n));\n",
        "b.js": "fetch('/x').then((res) => res.redirect());\n"})
    got = [(u["file"], u["line"]) for u in R.project_uses(root, names, "express", "npm") if u["api"] == "express.response.redirect"]
    assert got == [("a.js", 3)]
