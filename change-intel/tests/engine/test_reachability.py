"""Reachability: which project code calls the vulnerable part of a dependency (offline: recorded advisories)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from change_intel import cli
from change_intel.llm import FakeProvider
from change_intel.reachability import analyze, js_uses, python_uses, text_names

YAML_ADV = {"vulns": [{
    "id": "GHSA-8q59-q68h-6hv4", "aliases": ["CVE-2020-14343"], "summary": "Improper Input Validation in PyYAML",
    "details": "A vulnerability was discovered in the PyYAML library in versions before 5.4, where it is susceptible to "
               "arbitrary code execution when it processes untrusted YAML files through the full_load method or with "
               "the FullLoader loader.",
    "affected": [{"package": {"name": "PyYAML", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]}]}
VAGUE_ADV = {"vulns": [{
    "id": "GHSA-vague", "summary": "Denial of service in somelib", "details": "Crafted input can exhaust memory.",
    "affected": [{"package": {"name": "somelib", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}]}
GO_STYLE = {"vulns": [{
    "id": "GO-like", "summary": "x", "details": "y",
    "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                  "ecosystem_specific": {"imports": [{"path": "lodash", "symbols": ["template"]}]}}]}]}


def fetch_of(data):
    calls = []

    def fetch(url, payload=None):
        calls.append(payload)
        return data
    fetch.calls = calls
    return fetch


def make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    return tmp_path


# --------------------------------------------------------------------------- finding uses

def test_python_uses_resolve_aliases_and_from_imports():
    src = ("import yaml as y\nfrom yaml import FullLoader as FL, safe_load\nimport yaml.constructor\n\n"
           "def f(t):\n    a = y.load(t, Loader=FL)\n    b = safe_load(t)\n    return yaml.constructor.Foo\n")
    apis = {(u["api"], u["line"], u["call"]) for u in python_uses(src, ["yaml"]) if not u.get("import")}
    assert ("yaml.load", 6, True) in apis
    assert ("yaml.FullLoader", 6, False) in apis
    assert ("yaml.safe_load", 7, True) in apis
    assert ("yaml.constructor.Foo", 8, False) in apis


def test_python_uses_ignore_other_packages_and_bad_syntax():
    assert python_uses("import yamlx\nyamlx.load(1)\n", ["yaml"]) == []
    assert python_uses("def broken(:\n", ["yaml"]) == []


def test_js_uses_import_require_and_destructuring():
    src = ('import _ from "lodash";\nimport { template as tpl, merge } from "lodash";\n'
           'const { pick } = require("lodash");\nconst get = require("lodash/get");\n\n'
           '_.template(x);\ntpl(y);\nmerge(a, b);\npick(o, k);\nget(o, "a");\nrequire("lodash").zip(1);\n')
    apis = {(u["api"], u["line"]) for u in js_uses(src, "lodash") if not u.get("import")}
    assert {("lodash.template", 6), ("lodash.template", 7), ("lodash.merge", 8), ("lodash.pick", 9),
            ("lodash.get", 10), ("lodash.zip", 11)} <= apis
    assert js_uses('import x from "lodash-es";\nx.template(1);\n', "lodash") == []


def test_text_names_pick_code_like_words_only():
    names, strong = text_names({"summary": "", "details": "The full_load method or FullLoader loader in `yaml.load()`. "
                                                          "Versions 1.2.3 are affected, see https://x.y"}, ["yaml"])
    assert {"full_load", "FullLoader", "yaml.load"} <= names and strong
    assert not any(n.startswith("1.") or "http" in n for n in names)
    assert text_names({"summary": "Denial of service", "details": "Crafted input can exhaust memory."}, ["x"]) == (set(), False)


# --------------------------------------------------------------------------- verdicts

def test_reachable_with_file_and_line(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.3.1\n",
                                "app.py": "import yaml\n\ndef cfg(t):\n    return yaml.load(t, Loader=yaml.FullLoader)\n"})
    f = fetch_of(YAML_ADV)
    r = analyze(repo, "pyyaml", fetch=f)
    assert r["verdict"] == "reachable" and r["version"] == "5.3.1"
    a = r["advisories"][0]
    assert a["vulnerable_apis"] == ["yaml.FullLoader"] and a["names_from"] == "advisory text"
    assert a["sites"][0]["file"] == "app.py" and a["sites"][0]["line"] == 4
    assert f.calls == [{"version": "5.3.1", "package": {"name": "pyyaml", "ecosystem": "PyPI"}}]  # name + version only


def test_safe_api_only_is_not_affected(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.3.1\n",
                                "app.py": "from yaml import safe_load\n\ndef cfg(t):\n    return safe_load(t)\n"})
    # names guessed from the text can prove "reachable", never "safe": without the model the answer is unknown
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV))["verdict"] == "unknown"
    confirm = FakeProvider([{"text": json.dumps({"vulnerable_apis": [], "advisory_names": ["full_load", "FullLoader"]})}])
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV), provider=confirm)["verdict"] == "imported_not_affected"


def test_not_imported_and_test_only(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.3.1\n", "app.py": "print(1)\n"})
    r = analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV))
    assert r["verdict"] == "not_imported" and any("another dependency" in n for n in r["notes"])
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cfg.py").write_text("import yaml\n\ndef test_x():\n    yaml.full_load('a: 1')\n")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV))["verdict"] == "test_only"


def test_vague_advisory_is_unknown_not_safe(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "somelib==1.0\n", "app.py": "import somelib\nsomelib.parse(1)\n"})
    r = analyze(repo, "somelib", fetch=fetch_of(VAGUE_ADV))
    assert r["verdict"] == "unknown"          # used, nothing says which API: assume reachable


def test_osv_symbols_win_over_text(tmp_path):
    repo = make_repo(tmp_path, {"package.json": json.dumps({"dependencies": {"lodash": "4.17.15"}}),
                                "src/a.js": 'const _ = require("lodash");\n_.merge({}, {});\n_.template("x");\n'})
    r = analyze(repo, "lodash", fetch=fetch_of(GO_STYLE))
    a = r["advisories"][0]
    assert r["verdict"] == "reachable" and a["names_from"] == "osv" and a["vulnerable_apis"] == ["lodash.template"]
    assert [s["line"] for s in a["sites"]] == [3]


def test_model_adds_an_api_the_text_does_not_name(tmp_path):
    """yaml.load() without a Loader uses FullLoader in 5.x: the text does not say so, the model knows."""
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.3.1\n",
                                "app.py": "import yaml\n\ndef cfg(t):\n    return yaml.load(t)\n"})
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV))["verdict"] == "unknown"
    fake = FakeProvider([{"text": json.dumps({"vulnerable_apis": [
        {"api": "yaml.load", "confidence": 0.9, "why": "load() defaults to FullLoader before 6.0"},
        {"api": "os.system", "confidence": 1.0, "why": "not in the list: must be ignored"}],
        "advisory_names": ["full_load", "FullLoader"]})}])
    r = analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV), provider=fake)
    a = r["advisories"][0]
    assert r["verdict"] == "reachable" and a["vulnerable_apis"] == ["yaml.load"] and "model" in a["names_from"]
    sent = json.dumps(fake.requests)
    assert "yaml.load" in sent and "def cfg" not in sent      # API names only, never the project's code


def test_model_low_confidence_and_errors_change_nothing(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.3.1\n",
                                "app.py": "import yaml\n\ndef cfg(t):\n    return yaml.load(t)\n"})
    low = FakeProvider([{"text": json.dumps({"vulnerable_apis": [{"api": "yaml.load", "confidence": 0.3, "why": "?"}],
                                             "advisory_names": []})}])
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV), provider=low)["verdict"] == "unknown"
    broken = FakeProvider([{"text": "not json"}])
    r = analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV), provider=broken)
    assert r["verdict"] == "unknown" and "model" in (r["advisories"][0]["note"] or "")


def test_advisory_not_covering_the_version_is_dropped(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.4.1\n", "app.py": "import yaml\nyaml.full_load(1)\n"})
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV))["verdict"] == "no_advisories"


def test_lookup_failure_and_no_version(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML\n", "app.py": "import yaml\n"})
    assert analyze(repo, "pyyaml", fetch=fetch_of(YAML_ADV))["status"] == "no_version"

    def down(url, payload=None):
        raise OSError("offline")
    r = analyze(repo, "pyyaml", version="5.3.1", fetch=down)
    assert r["status"] == "lookup_failed"


def test_cli_exit_codes(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path, {"requirements.txt": "PyYAML==5.3.1\n",
                                "app.py": "import yaml\nyaml.load('a', Loader=yaml.FullLoader)\n"})
    import change_intel.depfix as depfix
    monkeypatch.setattr(depfix, "_http", fetch_of(YAML_ADV))
    import change_intel.reachability as reach
    monkeypatch.setattr(reach, "_http", fetch_of(YAML_ADV))
    monkeypatch.setattr(reach.analyze, "__kwdefaults__", {**reach.analyze.__kwdefaults__, "fetch": fetch_of(YAML_ADV)})
    assert cli.main(["reach", "--repo", str(repo), "--package", "pyyaml"]) == 0
    assert "app.py:2" in capsys.readouterr().out
    assert cli.main(["reach", "--repo", str(repo), "--package", "pyyaml", "--fail-on-reachable"]) == 3
    out = tmp_path / "r.json"
    assert cli.main(["reach", "--repo", str(repo), "--package", "pyyaml", "--out", str(out), "--json"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["verdict"] == "reachable"


@pytest.mark.parametrize("pkg,expect", [("PyYAML", ["yaml"]), ("beautifulsoup4", ["bs4"]), ("my-lib", ["my_lib"])])
def test_import_names(pkg, expect):
    from change_intel.reachability import import_names
    assert import_names(pkg, "pypi") == expect
