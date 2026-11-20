"""Vulnerable functions from fix commits (plan step 3.3). Offline: the "GitHub" repository is a local bare repo in
the cache folder and the installed version's code is passed in."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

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
