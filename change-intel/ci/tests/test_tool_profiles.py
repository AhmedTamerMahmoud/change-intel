"""Tool knowledge base (accuracy-plan step 14.1): policy/tool_profiles.toml and ci/tool_profiles.py."""

from __future__ import annotations

import re
import tomllib

import pytest

from conftest import CI_DIR, PROJECT_DIR

import client_catalogue
import tool_profiles

FACTS = PROJECT_DIR / "src" / "change_intel" / "facts.py"


def known_triggers() -> set[str]:
    """Change-fact names the engine can raise: FLAG_DOCS keys and lang:<language> (read from facts.py as text, so
    these tests need only the standard library, like ci/)."""
    src = FACTS.read_text(encoding="utf-8")
    flags = set(re.findall(r'^\s+"([a-z_.]+)": "', src.split("FLAG_DOCS = {", 1)[1].split("\n}", 1)[0], re.M))
    langs = set(re.findall(r'"\.[a-z0-9+]+":\s*"([a-z]+)"', src.split("LANGUAGES = {", 1)[1].split("\n}", 1)[0]))
    assert "deps.changed" in flags and "python" in langs
    return flags | {f"lang:{lang}" for lang in langs}


@pytest.fixture(scope="module")
def kb():
    profiles, errors = tool_profiles.load(tool_profiles.DEFAULT_PROFILES, tool_profiles.DEFAULT_TESTS)
    assert errors == []
    return profiles


def test_step_14_1_targets(kb):
    # at least 15 tools, covering SAST, SCA, secrets, IaC, container and DAST
    assert len(kb) >= 15
    assert {"sast", "sca", "secrets", "iac", "container", "dast"} <= {p.kind for p in kb.values()}


def test_every_mapping_has_a_reason():
    data = tomllib.loads(tool_profiles.DEFAULT_PROFILES.read_text(encoding="utf-8"))
    for pid, spec in data["profiles"].items():
        for f in ("why_format", "why_categories", "why_min_risk", "why_triggers"):
            assert spec.get(f, "").strip(), (pid, f)
        assert spec["stands_in_for"] and all(v.strip() for v in spec["stands_in_for"].values()), pid
        assert not spec.get("baseline") or spec.get("why_baseline", "").strip(), pid


def test_triggers_are_change_facts_the_engine_raises(kb):
    known = known_triggers()
    for p in kb.values():
        assert set(p.triggers) <= known, (p.id, set(p.triggers) - known)


def test_formats_are_ones_the_gate_reads(kb):
    assert {p.format for p in kb.values()} <= set(client_catalogue.FORMATS)


def test_every_added_test_of_our_catalogue_has_a_stand_in(kb):
    """14.2 maps required_tests labels to client jobs through stands_in_for: list the tests no profile covers, so the
    gap is known. Today: the two-user harness tests (our own, no off-the-shelf tool), sca_new_packages (registry
    vetting) and our own Semgrep logging rules."""
    tests = tomllib.loads(tool_profiles.DEFAULT_TESTS.read_text(encoding="utf-8"))["tests"]
    covered = {t for p in kb.values() for t in p.stands_in_for}
    assert covered - set(tests) == set()
    assert set(tests) - covered == {"authz_two_user_tests", "authn_session_tests", "sca_new_packages",
                                    "sast_semgrep_logging"}


@pytest.mark.parametrize("spec, needle", [
    ({"tool": "x"}, "kind must be"),
    ({"stands_in_for": {"sca_osv_scanner": ""}}, "has no reason"),
    ({"stands_in_for": {"no_such_test": "r"}}, "is not a test"),
    ({"categories": [], "triggers": []}, "nothing would ever select it"),
    ({"triggers": ["Deps Changed"]}, "change-fact names"),
    ({"docs": "http://x"}, "https://"),
    ({"baseline": True}, "why_baseline"),
    ({"format": "fpr"}, "format must be"),
])
def test_profile_validation(spec, needle):
    good = {"tool": "T", "kind": "sca", "docs": "https://x", "format": "sarif", "categories": ["dependencies"],
            "min_risk": "low", "triggers": [], "stands_in_for": {"sca_osv_scanner": "r"}, "why_format": "r",
            "why_categories": "r", "why_min_risk": "r", "why_triggers": "r"}
    if spec.get("kind") is None and "tool" in spec:
        good.pop("kind")
    _, errors = tool_profiles.parse({"schema": 1, "profiles": {"t": {**good, **spec}}}, {"sca_osv_scanner"})
    assert any(needle in e for e in errors), errors


def test_client_job_takes_defaults_from_a_profile(kb):
    cat = client_catalogue.parse(tomllib.loads("""
schema = 1
[settings]
baseline = ["gitleaks"]
[jobs.gitleaks]
profile = "gitleaks"
results = "gitleaks.sarif"
[jobs.snyk]
profile = "snyk-open-source"
results = "snyk.sarif"
min_risk = "medium"            # the client's own value wins
[jobs.zap]
profile = "zap-baseline"
"""), profiles=kb)
    assert cat.errors == []
    snyk = cat.jobs["snyk"]
    assert snyk.format == "sarif" and snyk.categories == ["dependencies"] and snyk.triggers == ["deps.changed"]
    assert snyk.min_risk == "medium" and snyk.profile == "snyk-open-source"
    assert cat.jobs["zap"].format == "exit" and "routes" in cat.jobs["zap"].triggers


def test_client_job_profile_errors(kb):
    bad = client_catalogue.parse(tomllib.loads("""
schema = 1
[settings]
baseline = ["a"]
[jobs.a]
profile = "no-such-tool"
[jobs.b]
profile = "semgrep"           # SARIF, so it needs its results file
"""), profiles=kb)
    assert any("unknown profile 'no-such-tool'" in e for e in bad.errors)
    assert any("jobs.b" in e and "needs a results file" in e for e in bad.errors)


def test_cli(capsys):
    assert tool_profiles.main([]) == 0
    assert "27 profiles" in capsys.readouterr().out


def test_profiles_ship_in_the_engine_image():
    # the image copies ci/ and policy/ (Dockerfile); decide reads the knowledge base from there
    dockerfile = (PROJECT_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "policy" in dockerfile and tool_profiles.DEFAULT_PROFILES.parent.name == "policy"
    assert CI_DIR.name == "ci"


def test_14_1_review_mappings(kb):
    """14.1 review (15 Dec): mappings the first version missed, each from the tool's own documentation."""
    # the Dockerfile and Kubernetes questions are answered by the general IaC scanners too
    for pid in ("checkov", "trivy-config", "kics"):
        assert {"container_trivy_hadolint", "iac_kube_linter"} <= set(kb[pid].stands_in_for), pid
    # SQL built from strings is a data_access rule in each language linter
    for pid in ("bandit", "gosec", "spotbugs-findsecbugs"):
        assert "data_access" in kb[pid].categories, pid
    # every image scanner reacts to what changes the image: the Dockerfile and the dependencies
    for pid in ("trivy-image", "grype", "snyk-container"):
        assert {"dockerfile", "deps.changed"} <= set(kb[pid].triggers), pid
        assert "dependencies" in kb[pid].categories, pid
    # a lock-file-only change is still a dependency change for the dependency review action
    assert "deps.changed" in kb["github-dependency-review"].triggers
    assert "compose" in kb["kics"].triggers
    assert "ci_cd_pipeline" in kb["checkov"].categories
