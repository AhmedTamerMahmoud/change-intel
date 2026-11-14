"""ci/deps/new_packages.py with a fake deps.dev / npm (no network) and CI-side fact triggers."""

from __future__ import annotations

import sys
from datetime import datetime, timezone

from conftest import CI_DIR

sys.path.insert(0, str(CI_DIR / "deps"))
import new_packages as np  # noqa: E402
from ci_common import load_catalogue, select_tests  # noqa: E402

NOW = datetime(2026, 11, 14, tzinfo=timezone.utc)


def fake(routes: dict):
    def fetch(url):
        for key, value in routes.items():
            if url.endswith(key):
                return value
        raise np.NotFound(url)
    return fetch


def pkg(*versions):
    return {"versions": [{"versionKey": {"version": v}, "publishedAt": t, "isDefault": d} for v, t, d in versions]}


def dep(name, version, change="added", eco="PYPI"):
    return {"ecosystem": eco, "name": name, "version": version, "change": change, "file": "requirements.txt"}


def levels(r):
    return {f["check"]: f["level"] for f in r["findings"]}


def test_missing_package_fails():
    r = np.check_package(dep("reqeusts", "1.0"), fetch=fake({}), now=NOW)
    assert levels(r) == {"not_found": "fail"}


def test_advisories_and_brand_new_package_fail():
    routes = {"/packages/evil": pkg(("1.0.0", "2026-11-10T00:00:00Z", True)),
              "/packages/evil/versions/1.0.0": {"publishedAt": "2026-11-10T00:00:00Z",
                                               "advisoryKeys": [{"id": "MAL-2026-1"}]}}
    r = np.check_package(dep("evil", "==1.0.0"), fetch=fake(routes), now=NOW)
    assert levels(r)["new_package"] == "fail" and levels(r)["advisories"] == "fail"
    assert levels(r)["new_version"] == "warn" and levels(r)["no_source_repo"] == "warn"


def test_good_package_with_range_uses_default_version_and_scorecard():
    routes = {"/packages/pyjwt": pkg(("2.9.0", "2024-08-01T00:00:00Z", False), ("2.10.1", "2024-11-20T00:00:00Z", True)),
              "/packages/pyjwt/versions/2.10.1": {"publishedAt": "2024-11-20T00:00:00Z", "relatedProjects": [
                  {"projectKey": {"id": "github.com/jpadilla/pyjwt"}, "relationType": "SOURCE_REPO"}]},
              "/projects/github.com%2Fjpadilla%2Fpyjwt": {"scorecard": {"overallScore": 6.9}}}
    r = np.check_package(dep("pyjwt", ">=2.9"), fetch=fake(routes), now=NOW)
    assert r["findings"] == [] and r["version"] == "2.10.1" and r["info"]["scorecard"] == 6.9


def test_npm_install_scripts_warn_and_upgrade_skips_package_checks():
    routes = {"/packages/esbuild": pkg(("0.25.0", "2025-02-08T00:00:00Z", True)),
              "/packages/esbuild/versions/0.25.0": {"publishedAt": "2025-02-08T00:00:00Z", "relatedProjects": []},
              "registry.npmjs.org/esbuild/0.25.0": {"scripts": {"postinstall": "node install.js"}}}
    r = np.check_package(dep("esbuild", "0.25.0", eco="NPM"), fetch=fake(routes), now=NOW)
    assert levels(r)["install_scripts"] == "warn"
    r = np.check_package(dep("esbuild", "0.25.0", change="upgraded", eco="NPM"), fetch=fake(routes), now=NOW)
    assert r["findings"] == []  # upgrades: version checks only


def test_exact_version():
    assert np.exact_version("==2.1.0") == "2.1.0" and np.exact_version("v1.4.2") == "v1.4.2"
    assert np.exact_version("^1.2.3") is None and np.exact_version(">=2,<3") is None and np.exact_version("") is None


def test_unsupported_ecosystem_is_info_only():
    r = np.check_package(dep("monolog/monolog", "3.8.0", eco="PACKAGIST"), fetch=fake({}), now=NOW)
    assert levels(r) == {"unsupported": "info"}


def test_ci_selection_applies_fact_triggers():
    cat = load_catalogue()
    a = {"schema": 1, "risk_level": "none", "deterministic_floor": "none", "categories": [], "signals": [],
         "tests": {"baseline": list(cat.baseline), "added": []}, "facts": {"flags": ["deps.added", "deps.changed"]}}
    sel = select_tests(cat, a)
    assert {"sca_new_packages", "sca_osv_scanner", "sca_trivy_all"} <= set(sel.added)
    assert sel.reasons["sca_new_packages"].startswith("trigger:")
    a["facts"] = {"flags": "not-a-list"}
    assert select_tests(cat, a).added == []
