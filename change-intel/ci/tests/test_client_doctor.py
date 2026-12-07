"""ci/client_doctor.py: the setup checker, against a fake GitHub API."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

from conftest import CI_DIR

import client_doctor

REPO = "acme/app"
EXAMPLE_WF = (CI_DIR / "github" / "client-pipeline-example.yml").read_text(encoding="utf-8")
CATALOGUE = (CI_DIR / "client-catalogue.example.toml").read_text(encoding="utf-8")


def b64(text: str) -> dict:
    return {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


def good() -> dict:
    """A repository set up as the setup guide says."""
    return {
        f"repos/{REPO}": {"default_branch": "main"},
        f"repos/{REPO}/branches/main/protection": {
            "required_status_checks": {"contexts": ["change-intel gate"]},
            "enforce_admins": {"enabled": True},
            "required_pull_request_reviews": {"require_code_owner_reviews": True}},
        f"repos/{REPO}/branches/main": {"protected": True, "protection": {"required_status_checks": {
            "contexts": ["change-intel gate"], "enforcement_level": "everyone"}}},
        f"repos/{REPO}/rules/branches/main": [],
        f"repos/{REPO}/environments/security-review": {
            "can_admins_bypass": False,
            "protection_rules": [{"type": "required_reviewers", "prevent_self_review": True,
                                  "reviewers": [{"type": "User", "reviewer": {"login": "a"}},
                                                {"type": "User", "reviewer": {"login": "b"}}]}]},
        f"repos/{REPO}/contents/.change-intel/catalogue.toml?ref=main": b64(CATALOGUE),
        f"repos/{REPO}/contents/.github/workflows?ref=main": [{"name": "security.yml",
                                                               "path": ".github/workflows/security.yml"}],
        f"repos/{REPO}/contents/.github/workflows/security.yml?ref=main": b64(EXAMPLE_WF),
        f"repos/{REPO}/contents/.github/CODEOWNERS?ref=main": b64("/.change-intel/ @sec\n/.github/workflows/ @sec\n"),
        f"repos/{REPO}/actions/secrets/CHANGE_INTEL_MODEL_KEY": {"name": "CHANGE_INTEL_MODEL_KEY"},
    }


def fake(data: dict, status: dict | None = None):
    def api(path: str):
        if status and path in status:
            return status[path], None
        return (200, data[path]) if path in data else (404, None)
    return api


def levels(findings, check):
    return [f.level for f in findings if f.check == check]


def test_a_good_setup_passes(capsys):
    assert client_doctor.main(["--repo", REPO], api=fake(good())) == 0
    out = capsys.readouterr().out
    assert "Everything checked is set up." in out


def test_admins_who_can_merge_past_the_gate_fail():
    # the client demo: branch protection did not include administrators, so an admin merged twice past the gate
    d = good()
    d[f"repos/{REPO}/branches/main/protection"]["enforce_admins"]["enabled"] = False
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "no-bypass") == ["fail"]


def test_a_gate_that_is_not_required_fails():
    d = good()
    d[f"repos/{REPO}/branches/main/protection"]["required_status_checks"]["contexts"] = ["tests"]
    d[f"repos/{REPO}/branches/main"]["protection"]["required_status_checks"]["contexts"] = ["tests"]
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "gate-required") == ["fail"]


def test_a_ruleset_with_a_bypass_list_fails():
    d = good()
    del d[f"repos/{REPO}/branches/main/protection"]
    d[f"repos/{REPO}/branches/main"] = {"protected": False}
    d[f"repos/{REPO}/rules/branches/main"] = [{"type": "required_status_checks", "ruleset_id": 7,
                                               "parameters": {"required_status_checks": [
                                                   {"context": "change-intel gate"}]}}]
    d[f"repos/{REPO}/rulesets/7"] = {"enforcement": "active", "bypass_actors": [{"actor_type": "RepositoryRole",
                                                                                 "actor_id": 5}]}
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "gate-required") == ["ok"]
    assert levels(findings, "no-bypass") == ["fail"]
    d[f"repos/{REPO}/rulesets/7"]["bypass_actors"] = []
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "no-bypass") == ["ok"]


def test_without_an_admin_token_it_reads_the_branch():
    # GitHub answers 404 on .../protection without admin rights; the branch itself still shows the required checks
    # and whether they bind admins (the client demo: enforcement_level "non_admins")
    d = good()
    d[f"repos/{REPO}/branches/main"]["protection"]["required_status_checks"]["enforcement_level"] = "non_admins"
    findings, _ = client_doctor.run(fake(d, {f"repos/{REPO}/branches/main/protection": 404}), REPO)
    assert levels(findings, "gate-required") == ["ok"]
    assert levels(findings, "no-bypass") == ["fail"]


def test_when_nothing_can_be_read_it_says_so():
    d = good()
    findings, _ = client_doctor.run(fake(d, {f"repos/{REPO}/branches/main/protection": 403,
                                             f"repos/{REPO}/branches/main": 403}), REPO)
    assert levels(findings, "gate-required") == ["warn"]          # never "fine" when it could not look


def test_reviewers():
    d = good()
    env = d[f"repos/{REPO}/environments/security-review"]
    env["protection_rules"][0]["reviewers"] = env["protection_rules"][0]["reviewers"][:1]
    env["protection_rules"][0]["prevent_self_review"] = False
    env["can_admins_bypass"] = True
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "reviewers") == ["warn", "warn", "warn"]
    env["protection_rules"] = []
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "reviewers") == ["fail"]
    del d[f"repos/{REPO}/environments/security-review"]
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "reviewers") == ["fail"]


def test_catalogue_missing_or_broken_fails():
    d = good()
    del d[f"repos/{REPO}/contents/.change-intel/catalogue.toml?ref=main"]
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "catalogue") == ["fail"]
    d[f"repos/{REPO}/contents/.change-intel/catalogue.toml?ref=main"] = b64("schema = 1\n[settings]\nbaseline = [\"x\"]\n")
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "catalogue") == ["fail"]


def test_workflow_checks():
    wf = EXAMPLE_WF
    assert levels(client_doctor.check_workflows({"w.yml": wf}), "workflow") == ["ok"]
    tag = wf.replace(wf[wf.index("CHANGE_INTEL_IMAGE: ") + 20:].split("\n")[0], "ghcr.io/x/change-intel:latest")
    assert "fail" in levels(client_doctor.check_workflows({"w.yml": tag}), "workflow")
    prt = wf.replace("on:\n  pull_request:\n", "on:\n  pull_request_target:\n")
    assert "fail" in levels(client_doctor.check_workflows({"w.yml": prt}), "workflow")
    shallow = wf.replace("fetch-depth: 0", "fetch-depth: 1")
    assert "fail" in levels(client_doctor.check_workflows({"w.yml": shallow}), "workflow")
    nofp = wf.replace("--require-fingerprints", "")
    assert levels(client_doctor.check_workflows({"w.yml": nofp}), "workflow") == ["warn", "ok"]
    old = wf.replace("8182fde2ca122863485a7c90b6a253a8f2d133b05fd88b8f020a1c8a68d3322e", "0" * 64)
    assert "warn" in levels(client_doctor.check_workflows({"w.yml": old}), "workflow")
    assert levels(client_doctor.check_workflows({"w.yml": "name: ci\n"}), "workflow") == ["fail"]


def test_codeowners():
    assert levels(client_doctor.check_codeowners(None, None), "codeowners") == ["warn"]
    assert levels(client_doctor.check_codeowners("* @sec\n", True), "codeowners") == ["ok"]
    assert levels(client_doctor.check_codeowners("/.github/ @sec\n", True), "codeowners") == ["warn"]
    assert levels(client_doctor.check_codeowners("/.change-intel/ @s\n/.github/workflows/ @s\n", False),
                  "codeowners") == ["warn"]


def test_missing_model_key_is_a_warning():
    d = good()
    del d[f"repos/{REPO}/actions/secrets/CHANGE_INTEL_MODEL_KEY"]
    findings, _ = client_doctor.run(fake(d), REPO)
    assert levels(findings, "model-key") == ["warn"]


def test_pack_age_is_shown_not_enforced(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"built": "2026-11-01T00:00:00Z"}), encoding="utf-8")
    now = datetime(2026, 12, 6, tzinfo=timezone.utc)
    assert levels(client_doctor.check_pack(tmp_path, now), "pack") == ["warn"]
    assert levels(client_doctor.check_pack(tmp_path, datetime(2026, 11, 3, tzinfo=timezone.utc)), "pack") == ["ok"]
    assert levels(client_doctor.check_pack(tmp_path / "nope", now), "pack") == ["fail"]


def test_bad_repo_and_unreadable_repo():
    assert client_doctor.main(["--repo", "not a repo"], api=fake({})) == 2
    assert client_doctor.main(["--repo", REPO], api=fake({})) == 2


def test_report_file(tmp_path):
    d = good()
    d[f"repos/{REPO}/branches/main/protection"]["enforce_admins"]["enabled"] = False
    rep = tmp_path / "doctor.md"
    assert client_doctor.main(["--repo", REPO, "--report", str(rep)], api=fake(d)) == 1
    text = rep.read_text(encoding="utf-8")
    assert "1 problem(s) to fix" in text and "| ❌ | no-bypass |" in text


def test_unknown_admin_binding_is_never_ok():
    # the gate is required by branch protection, .../protection is not readable and the branch does not say whether
    # admins are bound (no enforcement_level): "could not read", not "nobody can merge past the gate"
    d = good()
    del d[f"repos/{REPO}/branches/main"]["protection"]["required_status_checks"]["enforcement_level"]
    findings, _ = client_doctor.run(fake(d, {f"repos/{REPO}/branches/main/protection": 404}), REPO)
    assert levels(findings, "gate-required") == ["ok"]
    assert levels(findings, "no-bypass") == ["warn"]
    msg = next(f.message for f in findings if f.check == "no-bypass")
    assert "administrators" in msg


def test_codeowners_patterns():
    covers = client_doctor.codeowners_covers
    for text in ("* @s", "/** @s", "/.change-intel/ @s", ".change-intel @s", "/.change-intel/** @s"):
        assert covers(text, ".change-intel/"), text
    assert covers("/.github/ @s", ".github/workflows/")
    for text in ("/.c @s", "/.change @s", "*.toml @s", "/.change-intel/catalogue.toml @s", "/.change-intel/",
                 "* @s\n/.change-intel/", "/.change-in*/ @s"):
        assert not covers(text, ".change-intel/"), text
    assert covers("/.change-intel/\n* @s", ".change-intel/")         # the last matching line wins
