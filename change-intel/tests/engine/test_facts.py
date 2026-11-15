"""Change facts (facts.py) and fact-triggered tests (policy.py, guard.py). No network."""

from __future__ import annotations

import pytest

from change_intel.change import Change
from change_intel.facts import dependency_changes, extract, summary
from change_intel.guard import check_invariants, finalize
from change_intel.policy import Catalogue, TestSpec
from change_intel.config import POLICY_FILE
from change_intel.policy import load_catalogue


def diff(path: str, body: str, new: bool = False) -> str:
    head = f"diff --git a/{path} b/{path}\n"
    head += ("new file mode 100644\n--- /dev/null\n" if new else f"--- a/{path}\n") + f"+++ b/{path}\n"
    return head + body


def deps_of(text: str) -> dict:
    return {(d["change"], d["name"]): d for f in Change.from_text(text).files for d in dependency_changes(f)}


def test_requirements_added_upgraded_removed():
    d = deps_of(diff("requirements.txt", "@@ -1,3 +1,3 @@\n flask==3.1.2\n-werkzeug==3.1.8\n-six\n"
                     "+Werkzeug==3.1.9\n+PyJWT[crypto]>=2.10\n"))
    assert d[("upgraded", "werkzeug")]["from"] == "3.1.8" and d[("upgraded", "werkzeug")]["version"] == "3.1.9"
    assert d[("added", "pyjwt")]["version"] == "2.10"
    assert ("removed", "six") in d
    assert not any(k[1] == "flask" for k in d)  # context line: unchanged


def test_requirements_downgrade_and_comments():
    d = deps_of(diff("requirements/prod.txt", "@@ -1,2 +1,2 @@\n # pinned\n-django==5.1.4\n+django==4.2.17\n"))
    assert ("downgraded", "django") in d


def test_package_json_with_and_without_section_header():
    with_header = diff("package.json", '@@ -5,6 +5,7 @@\n   "dependencies": {\n     "express": "^4.21.2",\n'
                                       '+    "jsonwebtoken": "9.0.2",\n     "lodash": "4.17.21"\n   },\n'
                                       '   "scripts": {\n+    "lint": "eslint ."\n')
    d = deps_of(with_header)
    assert ("added", "jsonwebtoken") in d and not any(k[1] == "lint" for k in d)
    mid_file = diff("package.json", '@@ -9,3 +9,4 @@\n     "lodash": "4.17.21",\n+    "axios": "1.7.9",\n'
                                    '+    "version": "2.0.0",\n+    "test": "jest"\n')
    d = deps_of(mid_file)
    assert ("added", "axios") in d
    assert not any(k[1] in ("version", "test") for k in d)


def test_go_mod_pom_gradle_gemfile_cargo_pyproject():
    d = deps_of(diff("go.mod", "@@ -3,4 +3,4 @@\n require (\n-\tgithub.com/gin-gonic/gin v1.9.1\n"
                               "+\tgithub.com/gin-gonic/gin v1.10.0\n+\tgolang.org/x/crypto v0.31.0 // indirect\n )\n"))
    assert ("upgraded", "github.com/gin-gonic/gin") in d and ("added", "golang.org/x/crypto") in d
    d = deps_of(diff("pom.xml", "@@ -20,5 +20,5 @@\n     <dependency>\n       <groupId>io.jsonwebtoken</groupId>\n"
                                "       <artifactId>jjwt</artifactId>\n-      <version>0.9.1</version>\n"
                                "+      <version>0.12.6</version>\n     </dependency>\n"))
    assert d[("upgraded", "io.jsonwebtoken:jjwt")]["from"] == "0.9.1"
    d = deps_of(diff("build.gradle", "@@ -1,2 +1,3 @@\n dependencies {\n"
                                     "+    implementation 'org.yaml:snakeyaml:1.33'\n }\n"))
    assert ("added", "org.yaml:snakeyaml") in d
    d = deps_of(diff("Gemfile", "@@ -1,2 +1,3 @@\n gem 'rails', '7.1.0'\n+gem \"devise\", \"4.9.4\"\n"))
    assert d[("added", "devise")]["version"] == "4.9.4"
    d = deps_of(diff("Cargo.toml", "@@ -1,5 +1,6 @@\n [package]\n name = \"app\"\n version = \"0.1.0\"\n"
                                   " [dependencies]\n+serde = { version = \"1.0.217\", features = [\"derive\"] }\n"))
    assert d[("added", "serde")]["version"] == "1.0.217" and not any(k[1] in ("name", "version") for k in d)
    d = deps_of(diff("pyproject.toml", '@@ -1,6 +1,7 @@\n [project]\n-version = "0.1.0"\n+version = "0.2.0"\n'
                                       ' dependencies = [\n     "httpx>=0.28",\n+    "pyyaml>=6.0.2",\n ]\n'))
    assert ("added", "pyyaml") in d and not any(k[1] in ("version", "httpx") for k in d)


def test_new_manifest_counts_everything_as_added():
    d = deps_of(diff("requirements.txt", "@@ -0,0 +1,2 @@\n+flask==3.1.2\n+gunicorn==23.0.0\n", new=True))
    assert {k for k in d} == {("added", "flask"), ("added", "gunicorn")}


def test_flags_for_files():
    text = (diff("Dockerfile", "@@ -1,2 +1,2 @@\n-FROM python:3.11-slim\n+FROM python:3.12-slim\n RUN pip install .\n")
            + diff("infra/main.tf", "@@ -1 +1,2 @@\n resource \"aws_s3_bucket\" \"b\" {}\n+# tag\n")
            + diff("k8s/deploy.yaml", "@@ -0,0 +1,3 @@\n+apiVersion: apps/v1\n+kind: Deployment\n+metadata: {}\n", new=True)
            + diff(".github/workflows/ci.yml", "@@ -1 +1,2 @@\n on: push\n+permissions: {}\n")
            + diff("package-lock.json", "@@ -1 +1 @@\n-{}\n+{ }\n")
            + diff("api/openapi.yaml", "@@ -1 +1,2 @@\n openapi: 3.1.0\n+info: {}\n")
            + diff("app/views.py", "@@ -1 +1,2 @@\n import os\n+x = 1\n"))
    f = extract(Change.from_text(text))
    for flag in ("dockerfile", "dockerfile.base_image", "iac", "iac.terraform", "iac.kubernetes", "ci",
                 "ci.github_actions", "deps.lockfile", "deps.changed", "openapi", "lang:python"):
        assert flag in f["flags"], flag
    assert "deps.added" not in f["flags"]
    assert f["languages"] == ["python"]
    assert "base image" in summary(f) and "lock file" in summary(f)


def test_readme_only_change_has_no_flags():
    assert extract(Change.from_text(diff("README.md", "@@ -1 +1 @@\n-a\n+b\n")))["flags"] == []


# --------------------------------------------------------------------------- triggers + guard

def _cat() -> Catalogue:
    tests = {b: TestSpec(b, (), "none") for b in ("sast_semgrep", "sca_trivy", "secrets_gitleaks")}
    tests["sca_new_packages"] = TestSpec("sca_new_packages", (), "medium", triggers=("deps.added",))
    tests["sca_osv_scanner"] = TestSpec("sca_osv_scanner", ("dependencies",), "low", triggers=("deps.changed",))
    tests["authz"] = TestSpec("authz", ("authorization",), "low")
    return Catalogue(("sast_semgrep", "sca_trivy", "secrets_gitleaks"), tests, "test")


def test_triggered_tests_are_added_without_any_signal():
    facts = {"flags": ["deps.added", "deps.changed"], "reasons": {"deps.added": "PyPI pyjwt 2.10 added"}}
    a, _ = finalize("c", [], _cat(), "none", facts=facts)
    ids = {t["id"]: t["reason"] for t in a["tests"]["added"]}
    assert set(ids) == {"sca_new_packages", "sca_osv_scanner"}
    assert "pyjwt" in ids["sca_new_packages"] and a["risk_level"] == "none" and a["facts"] == facts


def test_model_cannot_drop_a_triggered_test():
    verdict = {"risk_level": "none", "security_relevant": False, "categories": [], "explanation": "fine",
               "suggested_tests": []}
    a, _ = finalize("c", [], _cat(), "m", verdict, facts={"flags": ["deps.added"], "reasons": {}})
    assert [t["id"] for t in a["tests"]["added"]] == ["sca_new_packages"]
    a["tests"]["added"] = []
    with pytest.raises(AssertionError, match="fact-triggered"):
        check_invariants(a, _cat())


def test_real_catalogue_triggers():
    cat = load_catalogue(POLICY_FILE)
    hits = cat.triggered_by(["deps.added", "deps.changed"])
    assert {"sca_new_packages", "sca_osv_scanner", "sca_trivy_all"} <= set(hits)
    assert "container_trivy_image" in cat.triggered_by(["dockerfile"])
    assert "ci_actionlint_zizmor" in cat.triggered_by(["ci.github_actions"])
    assert set(cat.triggered_by(["lang:python"])) == {"sast_bandit", "sast_lang_python"}
    assert set(cat.triggered_by(["lang:typescript"])) == {"sast_lang_javascript"}
    assert set(cat.triggered_by(["lang:kotlin"])) == {"sast_lang_java"}
    assert set(cat.triggered_by(["lang:go"])) == {"sast_lang_go"}
    assert set(cat.triggered_by(["lang:php"])) == {"sast_lang_php"}
    assert cat.triggered_by(["lang:ruby", "lang:html", "lang:shell"]) == {}
    assert not set(cat.baseline) & set(cat.triggered_by(["deps.changed", "dockerfile", "iac", "ci.github_actions"]))


def _real_assess(path: str, body: str, new: bool = True):
    cat = load_catalogue(POLICY_FILE)
    facts = extract(Change.from_text(diff(path, body, new=new)))
    return finalize("c", [], cat, "none", facts=facts)[0]


@pytest.mark.parametrize("path,body,expected", [
    ("api/server.ts", "@@ -0,0 +1 @@\n+export const x = 1;\n", {"sast_lang_javascript"}),
    ("cmd/main.go", "@@ -0,0 +1 @@\n+package main\n", {"sast_lang_go"}),
    ("app/Main.kt", "@@ -0,0 +1 @@\n+fun main() {}\n", {"sast_lang_java"}),
    ("app/util.py", "@@ -0,0 +1 @@\n+x = 1\n", {"sast_lang_python", "sast_bandit"}),
])
def test_code_change_triggers_language_tests_at_risk_none(path, body, expected):
    a = _real_assess(path, body)
    assert a["risk_level"] == "none"
    assert {t["id"] for t in a["tests"]["added"]} == expected


def test_readme_only_diff_triggers_nothing():
    a = _real_assess("README.md", "@@ -1 +1 @@\n-a\n+b\n", new=False)
    assert a["tests"]["added"] == []


def test_every_catalogue_trigger_is_a_known_flag():
    """Catches typos: a trigger that facts.py can never emit would silently never fire."""
    from change_intel.facts import FLAG_DOCS, LANGUAGES
    langs = set(LANGUAGES.values())
    cat = load_catalogue(POLICY_FILE)
    for t in cat.tests.values():
        for trig in t.triggers:
            if trig.startswith("lang:"):
                assert trig[5:] in langs, f"{t.id}: {trig} is not a language facts.py can emit"
            else:
                assert trig in FLAG_DOCS, f"{t.id}: unknown trigger {trig}"
