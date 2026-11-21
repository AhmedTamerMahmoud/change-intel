"""Dependencies of dependencies from lockfiles (plan step 3.4). Offline: OSV is a fake."""

from __future__ import annotations

import json

from test_reachability import _commit, batch_fetch, make_repo  # noqa: E402  (same folder)

from change_intel import lockfiles as L
from change_intel.reachability import analyze_all, list_all_dependencies

NPM_V3 = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"dependencies": {"express": "^4.18.2"}},
    "node_modules/express": {"version": "4.18.2", "dependencies": {"body-parser": "1.20.1", "qs": "6.11.0"}},
    "node_modules/body-parser": {"version": "1.20.1", "dependencies": {"qs": "6.11.0"}},
    "node_modules/qs": {"version": "6.11.0"},
    "node_modules/body-parser/node_modules/qs": {"version": "6.10.3"},
    "node_modules/@scope/tool": {"version": "1.0.0", "dev": True},
    "node_modules/local": {"link": True, "resolved": "packages/local"}}})
NPM_V1 = json.dumps({"lockfileVersion": 1, "dependencies": {
    "express": {"version": "4.17.1", "requires": {"qs": "6.7.0"},
                "dependencies": {"qs": {"version": "6.7.0"}}},
    "jest": {"version": "26.0.0", "dev": True}}})
YARN_V1 = '''# yarn lockfile v1

express@^4.17.1:
  version "4.17.1"
  dependencies:
    qs "6.7.0"

"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.12.3"

qs@6.7.0:
  version "6.7.0"
'''
YARN_BERRY = '''__metadata:
  version: 6

"express@npm:^4.18.2":
  version: 4.18.2
  dependencies:
    qs: 6.11.0

"qs@npm:6.11.0":
  version: 6.11.0
'''
PNPM_V9 = '''lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      express:
        specifier: ^4.18.2
        version: 4.18.2

packages:

  express@4.18.2:
    resolution: {integrity: sha512-x}

  qs@6.11.0:
    resolution: {integrity: sha512-y}

  '@types/node@20.1.0': {}

snapshots:

  express@4.18.2:
    dependencies:
      qs: 6.11.0

  qs@6.11.0: {}
'''
POETRY = '''[[package]]
name = "requests"
version = "2.25.0"

[package.dependencies]
urllib3 = ">=1.21.1,<1.27"

[[package]]
name = "urllib3"
version = "1.26.5"
category = "main"
'''
UV = '''version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.25.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "1.26.5"
source = { registry = "https://pypi.org/simple" }
'''
PIPFILE = json.dumps({"default": {"requests": {"version": "==2.25.0"}, "urllib3": {"version": "==1.26.5"}},
                      "develop": {"pytest": {"version": "==6.0.0"}}})


def names(pk):
    return {(p["name"], p["version"], p["dev"]) for p in pk}


def test_npm_lock_v3_and_v1():
    pk, problem = L.parse("package-lock.json", NPM_V3, "package-lock.json")
    assert problem is None
    assert names(pk) == {("express", "4.18.2", False), ("body-parser", "1.20.1", False), ("qs", "6.11.0", False),
                         ("qs", "6.10.3", False), ("@scope/tool", "1.0.0", True)}        # a link is not a package
    qs = {p["version"]: p["parents"] for p in pk if p["name"] == "qs"}
    # resolved like Node: express gets the top-level qs, body-parser its own nested copy
    assert qs == {"6.11.0": ["express"], "6.10.3": ["body-parser"]}
    pk1, _ = L.parse("package-lock.json", NPM_V1, "package-lock.json")
    assert names(pk1) == {("express", "4.17.1", False), ("qs", "6.7.0", False), ("jest", "26.0.0", True)}


def test_yarn_classic_berry_and_pnpm():
    pk, _ = L.parse("yarn.lock", YARN_V1, "yarn.lock")
    assert {(p["name"], p["version"]) for p in pk} == {("express", "4.17.1"), ("@babel/core", "7.12.3"),
                                                        ("qs", "6.7.0")}
    assert next(p for p in pk if p["name"] == "qs")["parents"] == ["express"]
    pk, _ = L.parse("yarn.lock", YARN_BERRY, "yarn.lock")
    assert {(p["name"], p["version"]) for p in pk} == {("express", "4.18.2"), ("qs", "6.11.0")}
    pk, _ = L.parse("pnpm-lock.yaml", PNPM_V9, "pnpm-lock.yaml")
    assert {(p["name"], p["version"]) for p in pk} == {("express", "4.18.2"), ("qs", "6.11.0"), ("@types/node", "20.1.0")}
    assert next(p for p in pk if p["name"] == "qs")["parents"] == ["express"]


def test_python_locks():
    for name, text in (("poetry.lock", POETRY), ("uv.lock", UV), ("Pipfile.lock", PIPFILE)):
        pk, problem = L.parse(name, text, name)
        assert problem is None and ("urllib3", "1.26.5") in {(p["name"], p["version"]) for p in pk}, name
        assert "app" not in {p["name"] for p in pk}                     # the project itself is not a package
    pk, _ = L.parse("uv.lock", UV, "uv.lock")
    assert next(p for p in pk if p["name"] == "urllib3")["parents"] == ["requests"]


def test_a_broken_lockfile_is_reported_not_guessed():
    pk, problem = L.parse("package-lock.json", "{not json", "web/package-lock.json")
    assert pk == [] and "web/package-lock.json" in problem


def test_via_chain():
    pk, _ = L.parse("package-lock.json", NPM_V3, "package-lock.json")
    assert L.via("qs", pk, {"express"}) == "express > qs"
    pk2 = [{"name": "a", "parents": []}, {"name": "b", "parents": ["a"]}, {"name": "c", "parents": ["b"]}]
    assert L.via("c", pk2, {"a"}) == "a > b > c" and L.via("c", pk2, {"z"}) is None


def test_direct_dependency_takes_the_locked_version_and_the_rest_is_transitive(tmp_path):
    repo = make_repo(tmp_path, {"package.json": json.dumps({"dependencies": {"express": "^4.17.0"}}),
                                "package-lock.json": NPM_V3})
    deps, notes = list_all_dependencies(repo, ["package.json", "package-lock.json"])
    by = {(d["name"], d["version"]): d for d in deps}
    assert by[("express", "4.18.2")]["transitive"] is False          # the installed version, not the range's floor
    assert by[("qs", "6.10.3")]["transitive"] and by[("qs", "6.10.3")]["via"] == "express > body-parser > qs"
    assert notes == []


def test_a_transitive_package_is_never_called_safe(tmp_path):
    """The project does not import qs, but express does: `not_imported` is no evidence for a transitive package."""
    repo = make_repo(tmp_path, {"package.json": json.dumps({"dependencies": {"express": "4.18.2"}}),
                                "package-lock.json": NPM_V3, "app.js": "const express = require('express');\n"})
    r = analyze_all(repo, fetch=batch_fetch({"qs"}), fix_commits=False)
    qs = [p for p in r["packages"] if p["package"] == "qs"]
    assert qs and all(p["transitive"] and p["verdict"] == "unknown" for p in qs)
    assert r["checked"] == 1 and r["checked_transitive"] >= 4 and r["vulnerable_transitive"] == len(qs)


def test_a_pr_that_pulls_in_a_vulnerable_transitive_version_is_changed(tmp_path):
    old = NPM_V3.replace('"6.10.3"', '"6.11.0"')
    repo = make_repo(tmp_path, {"package.json": json.dumps({"dependencies": {"express": "4.18.2"}}),
                                "package-lock.json": old})
    base = _commit(repo, "base")
    (repo / "package-lock.json").write_text(NPM_V3, encoding="utf-8")       # body-parser now pins qs 6.10.3
    _commit(repo, "head")
    r = analyze_all(repo, changed_since=base, fetch=batch_fetch({"qs"}), fix_commits=False)
    by = {(p["package"], p["version"]): p for p in r["packages"]}
    assert by[("qs", "6.10.3")]["changed"] is True and by[("qs", "6.11.0")]["changed"] is False


def test_ci_review_rule_and_depfix_plan_for_transitive():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ci"))
    import run_depfix
    import run_deps
    rep = {"status": "ok", "checked": 1, "checked_transitive": 5, "packages": [
        {"package": "qs", "version": "6.10.3", "ecosystem": "npm", "advisories": 1, "transitive": True,
         "via": "express > body-parser > qs", "changed": True, "verdict": "unknown", "sites": []},
        {"package": "express", "version": "4.18.2", "ecosystem": "npm", "advisories": 2, "transitive": False,
         "changed": False, "verdict": "reachable", "sites": ["app.js:3"]}]}
    review, reasons = run_deps.decide(rep, None, True)
    assert review and "transitive via express > body-parser > qs" in reasons[0]
    md = run_deps.render(rep, review, reasons, None)
    assert "1 direct and 5 transitive" in md and "via express &gt; body-parser &gt; qs" in md or "via express > body-parser > qs" in md
    assert [p["package"] for p in run_depfix.plan(rep, 5)] == ["express"]     # depfix upgrades manifest entries only


def test_a_dependency_declared_without_a_version_is_direct_at_the_locked_version(tmp_path):
    pyproject = ('[project]\nname = "app"\ndependencies = ["requests"]\n\n[dependency-groups]\ndev = ["pytest>=8"]\n')
    repo = make_repo(tmp_path, {"pyproject.toml": pyproject, "uv.lock": UV,
                                "tests/fixtures/bad/uv.lock": "not toml ["})        # a fixture is not installed
    deps, notes = list_all_dependencies(repo, ["pyproject.toml", "uv.lock", "tests/fixtures/bad/uv.lock"])
    by = {d["name"]: d for d in deps}
    assert by["requests"]["transitive"] is False and by["requests"]["version"] == "2.25.0"
    assert by["urllib3"]["transitive"] is True and by["urllib3"]["via"] == "requests > urllib3"
    assert notes == []


def test_over_the_cap_a_changed_package_is_still_listed(tmp_path):
    lock = json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, **{f"node_modules/p{i}": {"version": "1.0.0"} for i in range(5)}}})
    repo = make_repo(tmp_path, {"package.json": json.dumps({"dependencies": {}}), "package-lock.json": lock})
    base = _commit(repo, "base")
    (repo / "package-lock.json").write_text(lock.replace('"node_modules/p4": {"version": "1.0.0"}',
                                                         '"node_modules/p4": {"version": "1.0.1"}'), encoding="utf-8")
    _commit(repo, "head")
    r = analyze_all(repo, changed_since=base, fetch=batch_fetch({f"p{i}" for i in range(5)}), max_packages=2,
                    fix_commits=False)
    by = {p["package"]: p for p in r["packages"]}
    assert set(by) == {f"p{i}" for i in range(5)} and by["p4"]["changed"] and not by["p4"].get("not_analysed")
    assert sum(1 for p in r["packages"] if p.get("not_analysed")) == 3
    assert all(p["verdict"] == "unknown" for p in r["packages"] if p.get("not_analysed"))
