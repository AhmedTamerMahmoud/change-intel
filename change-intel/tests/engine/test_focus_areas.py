"""Focused area question (plan step 11): only the named areas, each backed by a changed line from the diff."""

from __future__ import annotations

import json

from change_intel import engine as eng
from change_intel.change import Change
from change_intel.config import Settings
from change_intel.llm import FakeProvider

PATCH = """diff --git a/auth/saml.py b/auth/saml.py
--- a/auth/saml.py
+++ b/auth/saml.py
@@ -10,3 +10,3 @@ def login(req):
     resp = parse(req.form["SAMLResponse"])
-    verify_signature(resp, idp_cert)
+    log.info("saml user %s", resp.user)
     return session_for(resp.user)
"""
VERDICT = {"what_changed": "signature check removed", "control_touched": "SAML signature verification removed",
           "change_type": "weakens_control", "risk_level": "critical", "security_relevant": True,
           "categories": [{"name": "authentication", "confidence": 0.95,
                           "evidence": [{"file": "auth/saml.py", "lines": "11", "why": "no signature check"}]}],
           "explanation": "SAML responses are no longer verified."}


def run(tmp_path, monkeypatch, replies, focus=("crypto_secrets", "logging_errors"), verdict=VERDICT):
    s = Settings()
    s.rules_dir = tmp_path / "no-rules"
    s.policy_file = tmp_path / "no-policy.toml"
    s.semgrep = False
    s.agent.focus_areas = list(focus)
    s.agent.confirm_fix_label = False
    monkeypatch.setattr(eng, "collect", lambda change, rules, sg, *_: ([], []))
    fake = FakeProvider([{"text": json.dumps(verdict)}] + [{"text": json.dumps(r)} for r in replies])
    fake.direct = True
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "fake", s, provider=fake)
    return a, meta, fake


def names(a):
    return {c["name"] for c in a["categories"]} | {u["name"] for u in a.get("unconfirmed_areas") or []}


def test_focus_adds_an_area_backed_by_a_changed_line(tmp_path, monkeypatch):
    a, meta, fake = run(tmp_path, monkeypatch, [{"areas": [
        {"name": "crypto_secrets", "changed_line": "verify_signature(resp, idp_cert)"},
        {"name": "logging_errors", "changed_line": 'log.info("saml user %s", resp.user)'}]}])
    assert {"authentication", "crypto_secrets", "logging_errors"} <= names(a)
    assert meta["model_verdict"]["areas_added"] == ["crypto_secrets", "logging_errors"]
    q = fake.requests[1]
    assert "crypto_secrets" in q["system"] and "authorization" not in q["system"]


def test_focus_ignores_quotes_not_in_the_diff_and_areas_not_asked(tmp_path, monkeypatch):
    a, _, _ = run(tmp_path, monkeypatch, [{"areas": [
        {"name": "crypto_secrets", "changed_line": "hmac.compare_digest(a, b)"},
        {"name": "input_handling", "changed_line": "verify_signature(resp, idp_cert)"}]}])
    assert names(a) == {"authentication"}


def test_focus_off_by_default_and_skipped_for_ordinary_changes(tmp_path, monkeypatch):
    assert Settings().agent.focus_areas == []
    _, _, fake = run(tmp_path, monkeypatch, [], focus=())
    assert len(fake.requests) == 1
    plain = {**VERDICT, "change_type": "not_security", "risk_level": "none", "security_relevant": False}
    _, _, fake = run(tmp_path, monkeypatch, [], verdict=plain)
    assert len(fake.requests) == 1


def test_focus_only_asks_for_areas_the_verdict_lacks(tmp_path, monkeypatch):
    v = {**VERDICT, "categories": VERDICT["categories"] + [
        {"name": "crypto_secrets", "confidence": 0.9, "evidence": [{"file": "auth/saml.py", "why": "signature"}]}]}
    _, _, fake = run(tmp_path, monkeypatch, [{"areas": []}], verdict=v)
    assert "logging_errors" in fake.requests[1]["system"] and "- crypto_secrets:" not in fake.requests[1]["system"]


def test_a_failed_focus_answer_keeps_the_verdict(tmp_path, monkeypatch):
    s_a, meta, _ = run(tmp_path, monkeypatch, [])          # the fake has no reply left: the question fails
    assert meta["model_verdict"] is not None and names(s_a) == {"authentication"}
