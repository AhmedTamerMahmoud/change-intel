"""ci/matrix.py and the CI-side guard in ci_common.select_tests."""

from __future__ import annotations

import itertools
import json
import random

import pytest

import matrix
from ci_common import CATEGORIES, RISKS, risk_rank, select_tests
from conftest import FIXTURES, load_fixture

EXPECTED_ADDED = {
    "none.json": [],
    "low.json": ["iac_trivy_config", "container_trivy_hadolint"],
    "medium.json": ["sca_osv_scanner", "sca_trivy_all"],
    "high.json": ["authz_two_user_tests", "authn_session_tests", "sast_semgrep_deep", "dast_zap_baseline"],
    "invalid_model_fallback.json": ["sast_semgrep_deep", "dast_zap_baseline", "sast_semgrep_framework"],
}


def ids(m: dict) -> list[str]:
    return [e["id"] for e in m["include"]]


@pytest.mark.parametrize("name,added", EXPECTED_ADDED.items())
def test_fixture_matrices(catalogue, name, added):
    m, info = matrix.build(catalogue, load_fixture(name))
    assert ids(m) == catalogue.baseline + added
    assert [e["baseline"] for e in m["include"]] == [True] * len(catalogue.baseline) + [False] * len(added)


def test_unknown_ids_are_dropped(catalogue):
    m, info = matrix.build(catalogue, load_fixture("high.json"))
    assert "fuzz_everything_ai" not in ids(m)
    assert info["dropped"] == ["fuzz_everything_ai"]


def test_baseline_survives_an_assessment_that_drops_it(catalogue):
    a = load_fixture("medium.json")
    a["tests"]["baseline"] = []
    a["tests"]["added"] = [{"id": "sca_osv_scanner"}]
    m, _ = matrix.build(catalogue, a)
    assert ids(m)[:3] == catalogue.baseline


def test_policy_adds_tests_the_engine_forgot(catalogue):
    a = load_fixture("high.json")
    a["tests"]["added"] = []
    m, info = matrix.build(catalogue, a)
    assert "authz_two_user_tests" in ids(m)
    assert info["review_required"] is True


def test_risk_below_signal_floor_is_raised(catalogue):
    a = load_fixture("high.json")
    a["risk_level"] = "low"  # a model trying to lower the risk
    sel = select_tests(catalogue, a)
    assert sel.risk == "high"
    assert "authz_two_user_tests" in sel.added


def test_categories_from_signals_count_even_if_model_dropped_them(catalogue):
    a = load_fixture("high.json")
    a["categories"] = []
    assert "authz_two_user_tests" in select_tests(catalogue, a).added


def test_exclude_and_only_baseline(catalogue):
    a = load_fixture("medium.json")
    m, _ = matrix.build(catalogue, a, include_baseline=False)
    assert ids(m) == EXPECTED_ADDED["medium.json"]
    m, _ = matrix.build(catalogue, None, include_added=False)
    assert ids(m) == catalogue.baseline


def test_matrix_entries_carry_runner_settings(catalogue):
    m, _ = matrix.build(catalogue, load_fixture("high.json"))
    e = {x["id"]: x for x in m["include"]}
    assert e["secrets_gitleaks"]["fetch_depth"] == 0
    assert e["sca_trivy"]["fetch_depth"] == 1
    assert e["authz_two_user_tests"]["needs_app"] is True
    assert all(isinstance(x["timeout_minutes"], int) for x in m["include"])


def test_hostile_values_cannot_reach_the_matrix(catalogue):
    a = load_fixture("low.json")
    a["tests"]["added"] = [{"id": "x; curl evil | sh"}, {"id": {"nested": 1}}, "sast_semgrep_deep", 42,
                           {"id": "sca_trivy", "reason": "dup of baseline"}]
    m, info = matrix.build(catalogue, a)
    assert set(ids(m)) <= set(catalogue.tests)
    assert "sast_semgrep_deep" in ids(m)
    assert ids(m).count("sca_trivy") == 1
    assert len(info["dropped"]) == 3


@pytest.mark.parametrize("seed", range(25))
def test_random_assessments_never_lose_baseline_and_are_monotonic(catalogue, seed):
    rnd = random.Random(seed)
    cats = rnd.sample(CATEGORIES, rnd.randint(0, 4))
    junk = ["made_up_test", "", "../../etc/passwd"] + rnd.sample(list(catalogue.tests), 3)
    prev: set[str] = set()
    for risk in RISKS:
        a = {"schema": 1, "risk_level": risk, "deterministic_floor": "none", "security_relevant": True,
             "human_review": risk_rank(risk) >= 3, "categories": [{"name": c} for c in cats], "signals": [],
             "tests": {"baseline": [], "added": [{"id": j} for j in rnd.sample(junk, 2)]}}
        m, _ = matrix.build(catalogue, a)
        got = ids(m)
        assert got[:3] == catalogue.baseline
        assert set(got) <= set(catalogue.tests)
        assert len(got) == len(set(got))
        policy_part = set(select_tests(catalogue, {**a, "tests": {}}).added)
        assert prev <= policy_part, "a higher risk must never select fewer policy tests"
        prev = policy_part


def test_cli_writes_github_output(tmp_path, capsys):
    out = tmp_path / "gh_output"
    rc = matrix.main(["--assessment", str(FIXTURES / "high.json"), "--exclude-baseline", "--github-output", str(out)])
    assert rc == 0
    printed = json.loads(capsys.readouterr().out)
    kv = dict(line.split("=", 1) for line in out.read_text().splitlines())
    assert json.loads(kv["matrix"]) == printed
    assert kv["has_tests"] == "true" and kv["count"] == "4"
    assert kv["review_required"] == "true" and kv["risk"] == "high"
    assert json.loads(kv["dropped"]) == ["fuzz_everything_ai"]


@pytest.mark.parametrize("bad", ["not_json.json", "wrong_schema.json"])
def test_cli_invalid_assessment_keeps_baseline_and_forces_review(tmp_path, capsys, bad):
    out = tmp_path / "gh_output"
    rc = matrix.main(["--assessment", str(FIXTURES / "bad" / bad), "--github-output", str(out)])
    assert rc == 0
    m = json.loads(capsys.readouterr().out)
    assert ids(m)[:3] == ["sast_semgrep", "sca_trivy", "secrets_gitleaks"]
    assert "review_required=true" in out.read_text()


def test_cli_missing_file(tmp_path, capsys):
    rc = matrix.main(["--assessment", str(tmp_path / "nope.json"), "--exclude-baseline"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"include": []}


def test_cli_baseline_only_needs_no_assessment(capsys):
    assert matrix.main(["--baseline-only"]) == 0
    assert ids(json.loads(capsys.readouterr().out)) == ["sast_semgrep", "sca_trivy", "secrets_gitleaks"]


def test_cli_requires_assessment(capsys):
    with pytest.raises(SystemExit):
        matrix.main([])


def test_cli_rejects_broken_catalogue(tmp_path):
    cat = tmp_path / "tests.toml"
    cat.write_text("baseline = []\n", encoding="utf-8")
    assert matrix.main(["--baseline-only", "--catalogue", str(cat)]) == 2


def test_every_category_risk_pair_is_stable(catalogue):
    """Same input -> same matrix (ordering follows the catalogue)."""
    for cat_name, risk in itertools.product(CATEGORIES, RISKS):
        a = {"risk_level": risk, "categories": [{"name": cat_name}]}
        assert matrix.build(catalogue, a)[0] == matrix.build(catalogue, a)[0]


def test_unconfirmed_areas_still_select_their_policy_tests(catalogue):
    a = load_fixture("high.json")
    a["categories"] = []
    a["signals"] = []
    a["deterministic_floor"] = "none"
    a["tests"]["added"] = []
    assert "authz_two_user_tests" not in select_tests(catalogue, a).added
    a["unconfirmed_areas"] = [{"name": "authorization", "source": "model", "confidence": 0.7, "evidence": []}]
    sel = select_tests(catalogue, a)
    assert "authz_two_user_tests" in sel.added
    assert sel.reasons["authz_two_user_tests"].startswith("precaution: authorization (unconfirmed)")
    assert "authorization" not in sel.categories          # not asserted


def test_hint_signal_category_is_a_precaution_not_a_category(catalogue):
    a = load_fixture("high.json")
    a["categories"] = []
    a["signals"] = [dict(a["signals"][0], hint=True)]
    sel = select_tests(catalogue, a)
    assert "authorization" not in sel.categories
    assert "authz_two_user_tests" in sel.added


def test_validate_assessment_accepts_and_checks_unconfirmed_areas():
    from ci_common import validate_assessment
    a = load_fixture("high.json")
    assert validate_assessment(a) == []
    a["unconfirmed_areas"] = [{"name": "data_access", "source": "path", "confidence": 0.4, "evidence": []}]
    assert validate_assessment(a) == []
    a["unconfirmed_areas"] = [{"name": "nope", "source": "path"}, {"name": "data_access", "source": "x"}]
    assert len(validate_assessment(a)) == 2
    a["unconfirmed_areas"] = "x"
    assert any("unconfirmed_areas" in e for e in validate_assessment(a))
