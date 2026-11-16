"""policy/tests.toml: complete, consistent, and loadable by both CI and the engine."""

from __future__ import annotations

import re
import tomllib

import pytest

from ci_common import CATEGORIES, RISKS, RUNNERS, load_catalogue, risk_rank
from conftest import PROJECT_DIR
from install_tools import load_lock
from run_test import PLACEHOLDER

SPEC_BASELINE = ["sast_semgrep", "sca_trivy", "secrets_gitleaks"]
# Ids the engine's built-in seed catalogue (workstream A) and SPEC examples already use.
KNOWN_IDS = ["authz_two_user_tests", "sast_semgrep_deep", "iac_checkov", "container_trivy_hadolint",
             "ci_actionlint_zizmor", "dast_zap_baseline"]


def test_catalogue_loads_without_errors(catalogue):
    assert catalogue.errors == []


def test_baseline_matches_spec(catalogue):
    assert catalogue.baseline == SPEC_BASELINE
    for b in catalogue.baseline:
        assert catalogue.tests[b].categories == []


def test_every_spec_category_has_an_added_test(catalogue):
    covered = {c for t in catalogue.tests.values() if t.id not in catalogue.baseline for c in t.categories}
    assert set(CATEGORIES) <= covered, f"no test for {sorted(set(CATEGORIES) - covered)}"


@pytest.mark.parametrize("category", CATEGORIES)
def test_every_category_gets_a_test_at_medium_risk(catalogue, category):
    from ci_common import policy_matches
    assert policy_matches(catalogue, [category], "medium"), category


def test_engine_seed_ids_are_kept(catalogue):
    for tid in KNOWN_IDS:
        assert tid in catalogue.tests


def test_requested_tools_are_in_the_catalogue(catalogue):
    tools = " ".join(t.tool for t in catalogue.tests.values())
    for tool in ["semgrep", "trivy", "gitleaks", "zap", "checkov", "hadolint", "actionlint", "zizmor",
                 "osv-scanner", "two-user harness", "bandit"]:
        assert tool in tools, tool


def test_ids_are_simple(catalogue):
    for tid in catalogue.tests:
        assert re.fullmatch(r"[a-z][a-z0-9_]{2,60}", tid), tid


@pytest.mark.parametrize("field", ["tool", "description", "runner", "expected_runtime", "timeout_minutes",
                                   "findings_exit", "needs", "docs"])
def test_every_test_documents(catalogue, field):
    for t in catalogue.tests.values():
        assert field in t.raw, f"{t.id} lacks {field}"


def test_runner_specific_fields(catalogue):
    for t in catalogue.tests.values():
        assert t.runner in RUNNERS
        if t.runner in ("cmd", "each", "image"):
            assert t.raw.get("commands"), t.id
            assert all(isinstance(c, list) and all(isinstance(a, str) for a in c) for c in t.raw["commands"]), t.id
        if t.runner in ("each", "image"):
            assert t.raw.get("each"), t.id
        if t.runner == "zap":
            assert t.raw.get("zap_script") in ("zap-baseline.py", "zap-full-scan.py", "zap-api-scan.py")
            assert "{app_url}" in t.raw.get("zap_args", [])
            assert t.needs_app
        if t.runner == "authz":
            assert "{app_url}" in t.raw.get("authz_args", [])
            assert t.needs_app


def test_placeholders_are_known(catalogue):
    for t in catalogue.tests.values():
        for argv in t.raw.get("commands", []) + [t.raw.get("zap_args", []), t.raw.get("authz_args", [])]:
            for arg in argv:
                for m in re.finditer(r"(?<!\{)\{([a-z_]+)\}(?!\})", arg):
                    assert PLACEHOLDER.fullmatch(m.group(0)), f"{t.id}: unknown placeholder {m.group(0)}"


def test_base_placeholder_implies_history(catalogue):
    for t in catalogue.tests.values():
        text = repr(t.raw.get("commands", []))
        if "{base}" in text or "{head}" in text:
            assert t.needs_history, f"{t.id} uses base/head but does not ask for git history"


def test_needed_tools_are_pinned(catalogue):
    lock = load_lock()
    for t in catalogue.tests.values():
        for tool in t.needs:
            assert tool in lock, f"{t.id} needs {tool} which is not in tools.lock.toml"


def test_min_risk_sane(catalogue):
    for t in catalogue.tests.values():
        if t.id in catalogue.baseline:
            continue
        assert t.min_risk in RISKS and risk_rank(t.min_risk) >= risk_rank("low"), t.id
        # active scans only for high risk
        if t.id == "dast_zap_full":
            assert t.min_risk in ("high", "critical")


def test_local_semgrep_rule_files_exist(catalogue):
    for t in catalogue.tests.values():
        for arg in (a for c in t.raw.get("commands", []) for a in c):
            if arg.startswith("{policy}/"):
                assert (PROJECT_DIR / "policy" / arg[len("{policy}/"):]).is_file(), arg


def test_engine_style_parse_matches():
    """Parse the file the way the engine's policy.load_catalogue does (workstream A) and compare."""
    with open(PROJECT_DIR / "policy" / "tests.toml", "rb") as f:
        data = tomllib.load(f)
    cat = load_catalogue()
    assert data["baseline"] == cat.baseline
    for tid, spec in data["tests"].items():
        assert all(c in CATEGORIES for c in spec.get("categories", []))
        assert str(spec.get("min_risk", "low")).lower() in RISKS
        assert spec.get("description"), tid


def test_bad_catalogue_is_reported(tmp_path):
    p = tmp_path / "tests.toml"
    p.write_text('baseline = ["a", "missing"]\n[tests.a]\nrunner = "cmd"\ncategories = ["authz", "authorization"]\n'
                 'min_risk = "severe"\n[tests.b]\nrunner = "nope"\n', encoding="utf-8")
    errs = " | ".join(load_catalogue(p).errors)
    assert "unknown category 'authz'" in errs
    assert "unknown min_risk 'severe'" in errs
    assert "runner must be one of" in errs
    assert "'missing' has no [tests.missing]" in errs
    assert "must have categories = []" in errs


def test_empty_baseline_is_an_error(tmp_path):
    p = tmp_path / "tests.toml"
    p.write_text('baseline = []\n', encoding="utf-8")
    assert any("non-empty" in e for e in load_catalogue(p).errors)


@pytest.mark.parametrize("category", CATEGORIES)
def test_every_category_gets_a_test_at_low_risk(catalogue, category):
    from ci_common import policy_matches
    assert policy_matches(catalogue, [category], "low"), category


def test_no_tests_at_risk_none(catalogue):
    from ci_common import policy_matches
    assert policy_matches(catalogue, CATEGORIES, "none") == []


def test_readme_table_is_current():
    import catalogue_doc
    text = catalogue_doc.README.read_text(encoding="utf-8")
    assert catalogue_doc.render_readme(text) == text, "run: python ci/catalogue_doc.py --write"


def test_findings_exit_shape(catalogue):
    for t in catalogue.tests.values():
        spec = t.raw["findings_exit"]
        assert isinstance(spec, list) and spec, t.id
        if all(isinstance(x, list) for x in spec):
            assert len(spec) == len(t.raw.get("commands", [])), f"{t.id}: one findings_exit list per command"
        else:
            assert all(isinstance(x, int) and x > 0 for x in spec), t.id


def test_language_sast_tests_are_trigger_only(catalogue):
    """Past lesson: category-matched new tests broke the demo / matrix / gate fixtures. Language tests are
    deterministic fact triggers, scoped to the change, and never selected by category or risk."""
    from ci_common import policy_matches
    lang_tests = {t.id: t for t in catalogue.tests.values() if any(f.startswith("lang:") for f in t.raw.get("triggers", []))}
    assert {"sast_bandit", "sast_lang_python", "sast_lang_javascript", "sast_lang_java", "sast_lang_go",
            "sast_lang_php"} <= set(lang_tests)
    for t in lang_tests.values():
        assert t.id not in catalogue.baseline
        assert t.categories == [] and t.min_risk == "low", t.id
        assert t.needs_history, t.id
        assert all(f.startswith("lang:") for f in t.raw["triggers"]), t.id
    selected = set(policy_matches(catalogue, CATEGORIES, "critical"))
    assert not selected & set(lang_tests)


def test_semgrep_language_tests_follow_the_deep_command_shape(catalogue):
    for t in catalogue.tests.values():
        if t.id.startswith("sast_lang_"):
            argv = t.raw["commands"][0]
            assert argv[:6] == ["semgrep", "scan", "--metrics", "off", "--error", "--baseline-commit"], t.id
            assert argv[6] == "{base}" and t.raw["findings_exit"] == [1] and t.needs == ["semgrep"], t.id
            packs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
            assert packs and all(re.fullmatch(r"p/[a-z]+", p) for p in packs), t.id


def test_scope_only_on_image_tests_and_needs_history(catalogue):
    for t in catalogue.tests.values():
        if "scope" in t.raw:
            assert t.runner == "image" and t.raw["scope"] == "changed", t.id
            assert t.needs_history, f"{t.id}: scope = changed diffs base...head, so it needs git history"
    assert catalogue.tests["container_trivy_image"].raw.get("scope") == "changed"


def test_kube_linter_is_trigger_only(catalogue):
    """Same reason as the language tests: a new category-matched test would change the demo and gate fixtures."""
    from ci_common import policy_matches
    t = catalogue.tests["iac_kube_linter"]
    assert t.categories == [] and t.min_risk == "low" and t.needs == ["kube-linter"]
    assert set(t.raw["triggers"]) == {"iac.kubernetes", "iac.helm"}
    assert "iac_kube_linter" not in policy_matches(catalogue, CATEGORIES, "critical")


def test_container_and_iac_facts_trigger_their_scanners(catalogue):
    from ci_common import trigger_matches
    assert set(trigger_matches(catalogue, ["dockerfile"])) >= {"container_trivy_hadolint", "container_trivy_image",
                                                              "iac_trivy_config"}
    assert set(trigger_matches(catalogue, ["iac", "iac.kubernetes"])) >= {"iac_checkov", "iac_trivy_config",
                                                                         "iac_kube_linter"}
    assert "iac_kube_linter" not in trigger_matches(catalogue, ["iac", "iac.terraform"])


def test_dast_variants(catalogue):
    """Phase 4: routes / templates / OpenAPI changes add the passive ZAP baseline; an API definition adds the
    ZAP API scan (trigger-only, not_applicable without a definition); the active full scan stays high-risk only."""
    from ci_common import policy_matches, trigger_matches
    assert {"dast_zap_baseline", "dast_zap_api"} <= set(trigger_matches(catalogue, ["routes"]))
    assert "dast_zap_baseline" in trigger_matches(catalogue, ["templates"])
    api = catalogue.tests["dast_zap_api"]
    assert api.categories == [] and api.needs_app and api.raw["zap_script"] == "zap-api-scan.py"
    # No definition -> not_applicable before the app starts. `applies_to` on an app test would mean "skipped,
    # not configured", which fails the gate on every routes change in a repo without an API definition.
    assert api.raw["each"] and "applies_to" not in api.raw
    assert "{spec}" in api.raw["zap_args"] and "{app_url}" in api.raw["zap_args"]
    assert "dast_zap_api" not in policy_matches(catalogue, CATEGORIES, "critical")
    full = catalogue.tests["dast_zap_full"]
    assert not full.raw.get("triggers") and full.min_risk == "high"


def test_spec_placeholder_needs_each(catalogue):
    for t in catalogue.tests.values():
        if "{spec}" in repr(t.raw.get("zap_args", [])):
            assert t.runner == "zap" and t.raw.get("each"), t.id


def test_bandit_goes_through_the_changed_files_wrapper(catalogue):
    t = catalogue.tests["sast_bandit"]
    argv = t.raw["commands"][0]
    assert "{engine}/ci/sast/changed_scan.py" in argv and "--" in argv
    tool = argv[argv.index("--") + 1:]
    assert tool[0] == "bandit" and "@OUT@" in tool and "@FILES@" in tool
    assert t.needs == ["bandit"] and t.needs_history and t.categories == []
