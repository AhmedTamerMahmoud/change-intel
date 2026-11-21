"""Vulnerable functions from fix commits (plan step 3.3). Offline: the "GitHub" repository is a local bare repo in
the cache folder and the installed version's code is passed in."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from change_intel import fixsym as F
from change_intel.reachability import assess_advisory

ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@t"}


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=ENV)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def fix_repo(cache: Path, before: dict[str, str], after: dict[str, str], name: str = "acme/lib") -> str:
    """A cached 'GitHub' repo with a parent commit (before) and a fix commit (after). Returns the fix sha."""
    work = cache.parent / "work"
    work.mkdir(parents=True, exist_ok=True)
    git(work, "init", "-q")
    for files in (before, after):
        for p, t in files.items():
            f = work / p
            f.parent.mkdir(parents=True, exist_ok=True)
            if t is None:
                f.unlink()
            else:
                f.write_text(t)
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "c")
    sha = git(work, "rev-parse", "HEAD")
    bare = cache / name.replace("/", "__")
    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True, env=ENV)
    return sha


def adv(sha: str, name: str = "acme/lib") -> dict:
    return {"refs": [f"https://github.com/{name}/commit/{sha}"]}


LIB = '''def _check(text):
    return text


def load(text, loader=None):
    return _check(text)


def safe_load(text):
    return text.strip()


class Parser:
    def parse(self, text):
        return load(text)
'''
LIB_FIXED = LIB.replace("    return text\n\n\ndef load", "    if '!!' in text:\n        raise ValueError(text)\n"
                                                         "    return text\n\n\ndef load")


def run(tmp_path, before, after, version, module="mylib", eco="pypi", package="mylib"):
    cache = tmp_path / "cache"
    sha = fix_repo(cache, before, after)
    return F.analyze([adv(sha)], package, eco, [module], root=cache, version="1.0",
                     version_files=lambda *a: version)


def test_python_changed_helper_reaches_its_callers_only(tmp_path):
    r = run(tmp_path, {"mylib/core.py": LIB}, {"mylib/core.py": LIB_FIXED}, {"mylib/core.py": LIB})
    assert r.complete and "_check" in r.names and "load" in r.names
    assert "Parser" in r.names                     # parse() calls load(): the method marks its class
    assert "safe_load" not in r.names


def test_installed_version_callers_count_not_the_fix_parent(tmp_path):
    """requests 2.25 called extract_zipped_paths from every HTTPS request; the release the fix was made on did not."""
    old_version = LIB.replace("    return text.strip()", "    return _check(text).strip()")
    r = run(tmp_path, {"mylib/core.py": LIB}, {"mylib/core.py": LIB_FIXED}, {"mylib/core.py": old_version})
    assert r.complete and "safe_load" in r.names


def test_changed_function_missing_from_the_version_is_incomplete(tmp_path):
    renamed = LIB.replace("_check", "_verify")
    r = run(tmp_path, {"mylib/core.py": LIB}, {"mylib/core.py": LIB_FIXED}, {"mylib/core.py": renamed})
    assert not r.complete and any("not found" in n for n in r.notes)


def test_no_version_code_never_complete(tmp_path):
    r = run(tmp_path, {"mylib/core.py": LIB}, {"mylib/core.py": LIB_FIXED}, None)
    assert not r.complete and "load" in r.names     # can still prove reachable


def test_c_change_or_private_registry_function_is_incomplete(tmp_path):
    r = run(tmp_path, {"mylib/core.py": LIB, "src/_speedups.c": "int f(){return 0;}\n"},
            {"mylib/core.py": LIB_FIXED, "src/_speedups.c": "int f(){return 1;}\n"}, {"mylib/core.py": LIB})
    assert not r.complete and any("_speedups.c" in n for n in r.notes)
    lib = LIB + "\n\ndef _hook(x):\n    return x\n"
    r2 = run(tmp_path / "2", {"mylib/core.py": lib}, {"mylib/core.py": lib.replace("return x", "return str(x)")},
             {"mylib/core.py": lib})
    assert not r2.complete and any("nobody refers" in n for n in r2.notes)


def test_module_level_registration_belongs_to_its_class(tmp_path):
    lib = ('class Ctor:\n    def make(self, x):\n        return x\n\n\nCtor.register("a", Ctor.make)\n\n\n'
           'class Loader(Ctor):\n    pass\n\n\ndef load(s):\n    return Loader().make(s)\n\n\ndef dump(s):\n    return s\n')
    fixed = lib.replace('Ctor.register("a", Ctor.make)\n', "")
    r = run(tmp_path, {"mylib/c.py": lib}, {"mylib/c.py": fixed}, {"mylib/c.py": lib})
    assert r.complete and {"Ctor", "Loader", "load"} <= r.names and "dump" not in r.names


def test_tests_docs_and_changelog_do_not_count(tmp_path):
    r = run(tmp_path, {"mylib/core.py": LIB, "tests/test_core.py": "x = 1\n", "CHANGES.rst": "a\n"},
            {"mylib/core.py": LIB_FIXED, "tests/test_core.py": "x = 2\n", "CHANGES.rst": "b\n"}, {"mylib/core.py": LIB})
    assert r.complete


JS = ''';(function() {
  var FUNC_ERROR_TEXT = 'Expected a function';

  function runInContext(context) {
    function baseSet(object, path, value) {
      object[path] = value;
      return object;
    }
    function baseUniq(array) {
      var includes = arrayIncludes;
      return array.filter(function(v, i) { return includes(array, v) === i; });
    }
    function arrayIncludes(a, v) { return a.indexOf(v); }
    function zipObjectDeep(props, values) { return baseZip(props, values, baseSet); }
    function baseZip(p, v, assign) { return assign({}, p[0], v[0]); }
    function set(object, path, value) { return baseSet(object, path, value); }
    function includes(c, v) { return c.indexOf(v) > -1; }
    function chunk(array, size) { return [array.slice(0, size)]; }
    function uniq(array) { return baseUniq(array); }
    function a1() {} function a2() {} function a3() {} function a4() {}
    var range = createRange();
    function createRange() { return function(n) { return chunk([n], 1); }; }
    var lodash = {};
    lodash.zipObjectDeep = zipObjectDeep;
    lodash.chunk = chunk;
    lodash.first = uniq;
    return lodash;
  }
  var _ = runInContext();
}.call(this));
'''


def test_js_library_wrapper_locals_and_aliases(tmp_path):
    fixed = JS.replace("      object[path] = value;\n", "      if (path === '__proto__') return object;\n"
                                                         "      object[path] = value;\n")
    r = run(tmp_path, {"lodash.js": JS}, {"lodash.js": fixed}, {"package/lodash.js": JS},
            module="lodash", eco="npm", package="lodash")
    assert r.complete and {"baseSet", "zipObjectDeep", "set"} <= r.names
    assert not {"chunk", "uniq", "includes", "range"} & r.names      # `var includes` in baseUniq is a local


def test_js_wrapper_var_with_no_function_literal_is_followed(tmp_path):
    fixed = JS.replace("return [array.slice(0, size)];", "return size > 0 ? [array.slice(0, size)] : [];")
    r = run(tmp_path, {"lodash.js": JS}, {"lodash.js": fixed}, {"package/lodash.js": JS},
            module="lodash", eco="npm", package="lodash")
    assert r.complete and {"chunk", "createRange", "range"} <= r.names and "first" not in r.names


def test_js_module_exports_function_is_named_after_the_package(tmp_path):
    src = ("module.exports = function (args, opts) {\n  function setKey(obj, key, v) {\n    obj[key] = v;\n  }\n"
           "  var argv = {};\n  args.forEach(function (a) { setKey(argv, a, true); });\n  return argv;\n};\n")
    fixed = src.replace("    obj[key] = v;\n", "    if (key === '__proto__') return;\n    obj[key] = v;\n")
    r = run(tmp_path, {"index.js": src}, {"index.js": fixed}, {"package/index.js": src},
            module="minimist", eco="npm", package="minimist")
    assert r.complete and {"setKey", "minimist"} <= r.names


def _uses(*apis: str) -> list[dict]:
    return [{"api": a, "file": "app.py", "line": 1, "call": a, "text": a, "test": False} for a in apis]


def test_assess_uses_fix_names_and_model_adds_only():
    a = {"id": "GHSA-x", "aliases": [], "summary": "Problem in the library", "details": "", "severity": None,
         "symbols": [], "fixed": [], "refs": []}
    complete = F.FixResult(names={"load", "_check"}, changed=["c.py:_check"], complete=True)
    partial = F.FixResult(names={"load", "_check"}, changed=["c.py:_check"], complete=False)
    assert assess_advisory(a, _uses("mylib.load"), ["mylib"], fix=complete)["verdict"] == "reachable"
    assert assess_advisory(a, _uses("mylib.safe_load"), ["mylib"], fix=complete)["verdict"] == "imported_not_affected"
    assert assess_advisory(a, _uses("mylib.safe_load"), ["mylib"], fix=partial)["verdict"] == "unknown"

    class Model:      # names the vulnerable function: may add, must not clear with model_adds_only
        def structured(self, system, messages, schema):
            class R:
                text = '{"vulnerable_apis": [], "advisory_names": ["dump"]}'
            return R()
    assert assess_advisory(a, _uses("mylib.safe_load"), ["mylib"], provider=Model())["verdict"] == "imported_not_affected"
    assert assess_advisory(a, _uses("mylib.safe_load"), ["mylib"], provider=Model(),
                           model_adds_only=True)["verdict"] == "unknown"


def test_fix_commit_links():
    a = {"refs": ["https://github.com/a/b/commit/" + "1" * 40, "https://github.com/a/b/pull/3",
                  "https://github.com/A/B/commit/" + "1" * 40 + "#diff", "https://gitlab.com/x/y/commit/" + "2" * 40]}
    assert F.fix_commits([a]) == [("a/b", "1" * 40)]


# --------------------------------------------------------------------------- review fixes (20 Nov)

def test_a_function_moved_out_by_the_fix_counts_as_changed(tmp_path):
    """The fix deletes the module holding the vulnerable function (moved elsewhere): its old lines still count."""
    lib = "def safe_join(a, b):\n    return a + '/' + b\n"
    users = "from .paths import safe_join\n\n\ndef serve(p):\n    return safe_join('/srv', p)\n\n\ndef other():\n    return 1\n"
    r = run(tmp_path, {"mylib/paths.py": lib, "mylib/files.py": users},
            {"mylib/paths.py": None, "mylib/safe.py": lib.replace("return a", "assert '..' not in b\n    return a"),
             "mylib/files.py": users.replace(".paths", ".safe")},
            {"mylib/paths.py": lib, "mylib/files.py": users})
    assert {"safe_join", "serve"} <= r.names and "other" not in r.names


def test_a_flipped_return_is_a_change_even_when_both_texts_exist_elsewhere(tmp_path):
    lib = ("def is_safe_path(p):\n    if '..' in p:\n        return True\n    return False\n\n\n"
           "def serve(p):\n    return is_safe_path(p)\n\n\ndef ok():\n    return True\n\n\ndef no():\n    return False\n")
    fixed = lib.replace("    if '..' in p:\n        return True\n", "    if '..' in p:\n        return False\n")
    r = run(tmp_path, {"mylib/core.py": lib}, {"mylib/core.py": fixed}, {"mylib/core.py": lib})
    assert r.complete and {"is_safe_path", "serve"} <= r.names


def test_js_member_function_reaches_its_object_and_the_export(tmp_path):
    """express: `res.location = function location()` reaches `res`, then the app factory that exports it."""
    response = ("var res = Object.create(proto);\nmodule.exports = res;\n"
                "res.location = function location(url) {\n  return this.set('Location', url);\n};\n"
                "res.redirect = function redirect(url) {\n  this.location(url);\n};\n")
    app = ("var res = require('./response');\nexports = module.exports = createApplication;\n"
           "function createApplication() {\n  var app = {};\n  app.response = Object.create(res);\n  return app;\n}\n")
    fixed = response.replace("  return this.set('Location', url);", "  return this.set('Location', encode(url));")
    index = "module.exports = require('./lib/express');\n"
    r = run(tmp_path, {"index.js": index, "lib/response.js": response, "lib/express.js": app},
            {"index.js": index, "lib/response.js": fixed, "lib/express.js": app},
            {"package/package.json": '{"name": "express", "main": "index.js"}', "package/index.js": index,
             "package/lib/response.js": response, "package/lib/express.js": app},
            module="express", eco="npm", package="express")
    assert {"location", "res", "createApplication", "<mod:lib/express>", "express"} <= r.names


def test_js_file_exports_are_modules_not_the_package(tmp_path):
    """lodash's npm package has one file per function (`module.exports = chunk`): only the main file is `lodash`."""
    files = {"package/package.json": '{"main": "lodash.js"}', "package/lodash.js": JS,
             "package/template.js": "function template(s) { return s; }\nmodule.exports = template;\n",
             "package/core.js": "var lodash = {};\nlodash.chunk = function chunk(a) { return a; };\n"
                                "module.exports = lodash;\n"}
    g = F.js_graph(files, "lodash")
    names = {n.name for n in g.nodes.values()}
    assert "<mod:template>" in names and "<mod:core>" in names
    tpl = next(n for n in g.nodes.values() if n.name == "<mod:template>")
    assert tpl.refs == {"template"}


def test_package_called_as_a_function_is_never_cleared_by_the_fix_analysis():
    a = {"id": "GHSA-x", "aliases": [], "summary": "Open redirect", "details": "", "severity": None,
         "symbols": [], "fixed": [], "refs": []}
    fix = F.FixResult(names={"location"}, changed=["r.js:location"], complete=True)
    uses = [{"api": "express", "file": "s.js", "line": 2, "call": "express()", "text": "", "test": False}]
    assert assess_advisory(a, uses, ["express"], fix=fix)["verdict"] == "unknown"


# --------------------------------------------------------------------------- argument-aware walk (MT04, 21 Nov)

FALLBACK_LIB = {
    "lib/__init__.py": (
        "from .loaders import Unsafe, Safe, Base\n\n\n"
        "def load(stream, Loader=None):\n    if Loader is None:\n        Loader = Unsafe\n    return Loader(stream).get()\n\n\n"
        "def safe_load(stream):\n    return load(stream, Safe)\n\n\n"
        "def full_load(stream):\n    return load(stream)\n\n\n"
        "def kw_load(stream):\n    return load(stream, Loader=Safe)\n\n\n"
        "def star_load(*a, **k):\n    return load(*a, **k)\n\n\n"
        "def register(tag, Loader=None):\n    if Loader is None:\n        Unsafe.register(tag)\n"
        "        Base.register(tag)\n    else:\n        Loader.register(tag)\n"),
    "lib/loaders.py": (
        "class Base:\n    @classmethod\n    def register(cls, tag):\n        pass\n\n    def get(self):\n        return 1\n\n\n"
        "class Unsafe(Base):\n    def get(self):\n        return 2\n\n\n"
        "class Safe(Base):\n    pass\n\n\nSafe.register('x')\nUnsafe.register('python/object')\n"),
}


def test_a_fallback_used_only_when_the_parameter_is_left_out_is_not_reached_by_callers_that_pass_it():
    g = F.py_graph(FALLBACK_LIB)
    names, _ = F._closure(g, [i for i in g.nodes if i.startswith("lib/loaders.py:Unsafe@")])   # the fix changed it
    assert {"load", "full_load", "star_load", "register", "Unsafe"} <= names        # default path, or arguments not known
    assert "safe_load" not in names and "kw_load" not in names           # always pass a Loader
    # `Safe.register('x')` is the class's (inherited) method, not the module function `register`; and `register`
    # reaching Unsafe only in its fallback does not make `Safe` vulnerable
    assert "Safe" not in names


def test_a_bare_call_to_the_same_name_still_counts():
    lib = dict(FALLBACK_LIB)
    lib["lib/loaders.py"] += "\n\ndef helper():\n    return register('y')\n"
    lib["lib/loaders.py"] = "from . import register\n" + lib["lib/loaders.py"]
    g = F.py_graph(lib)
    names, _ = F._closure(g, [i for i in g.nodes if i.startswith("lib/loaders.py:Unsafe@")])
    assert "helper" in names                  # calls register without a Loader: the fallback runs


FB_HEAD = ("from .loaders import Unsafe, Safe\n\n\n"
           "def load(s, Loader=None):\n    if Loader is None:\n        Loader = Unsafe\n    return Loader\n\n\n")
FB_LOADERS = {"lib/loaders.py": "class Unsafe:\n    pass\n\n\nclass Safe:\n    pass\n\n\nUnsafe.x = 1\n"}


def _fb_names(init: str) -> set[str]:
    g = F.py_graph({**FB_LOADERS, "lib/__init__.py": FB_HEAD + init})
    return F._closure(g, [i for i in g.nodes if i.startswith("lib/loaders.py:Unsafe@")])[0]


@pytest.mark.parametrize("init", [
    "def g(s, Loader=None):\n    return load(s, Loader)\n",                 # forwards its own None default
    "def g(s):\n    return load(s, None)\n",
    "def g(s):\n    return load(s, Loader=None)\n",
    "def g(s, opts):\n    L = opts.get('loader')\n    return load(s, L)\n",   # a local may be None
    "class K:\n    def g(self, s):\n        return load(s, self.loader)\n",
    "def g(s):\n    return load(s, pick())\n",                               # a call may return None
    "DEFAULT = None\n\n\ndef g(s):\n    return load(s, DEFAULT)\n",       # a module name that holds None
    "def g(*a):\n    return load(*a)\n",
])
def test_an_argument_that_may_be_none_takes_the_fallback(init):
    """Review 21 Nov: each of these was called 'not reached' (a possible false 'not affected')."""
    assert "g" in _fb_names(init)


@pytest.mark.parametrize("init", ["def g(s):\n    return load(s, Safe)\n", "def g(s):\n    return load(s, Loader=Safe)\n"])
def test_a_package_class_as_the_argument_skips_the_fallback(init):
    assert "g" not in _fb_names(init)


def test_a_parameter_reassigned_outside_its_none_check_is_no_fallback():
    g = F.py_graph({**FB_LOADERS, "lib/__init__.py": (
        "from .loaders import Unsafe, Safe\n\n\ndef load(s, Loader=None):\n    Loader = pick(Loader)\n"
        "    if Loader is None:\n        Loader = Unsafe\n    return Loader\n\n\ndef safe(s):\n    return load(s, Safe)\n")})
    assert "safe" in F._closure(g, [i for i in g.nodes if i.startswith("lib/loaders.py:Unsafe@")])[0]


def test_recursion_through_the_module_name_still_counts():
    g = F.py_graph({**FB_LOADERS, "lib/__init__.py": (
        "import lib\nfrom .loaders import Unsafe, Safe\n\n\n"
        "def reg(tag, Loader=None):\n    if Loader is None:\n        Unsafe.x = tag\n        return\n"
        "    lib.reg(tag)\n\n\ndef safe(tag):\n    return reg(tag, Safe)\n")})
    names = F._closure(g, [i for i in g.nodes if i.startswith("lib/loaders.py:Unsafe@")])[0]
    assert "safe" in names        # reg(tag, Safe) calls lib.reg(tag) without a Loader: the fallback runs
