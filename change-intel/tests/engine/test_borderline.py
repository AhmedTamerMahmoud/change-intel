"""Borderline second question (plan step 12.3): who reaches the changed code; only ever raises medium -> high."""

from __future__ import annotations

import json

from change_intel import engine as eng
from change_intel.agent import is_borderline
from change_intel.change import Change
from change_intel.config import Settings
from change_intel.llm import FakeProvider, PairProvider

PATCH = """diff --git a/app/auth.py b/app/auth.py
--- a/app/auth.py
+++ b/app/auth.py
@@ -1,3 +1,4 @@ def current_user(req):
     tok = req.headers.get("X-Token")
+    if not tok: raise Unauthorized()
     return lookup(tok)
"""


def V(risk="medium", ct="security_fix"):
    return {"what_changed": "token check added", "control_touched": "token check", "change_type": ct,
            "risk_level": risk, "security_relevant": True, "categories": [], "explanation": "Adds a check."}


def settings(tmp_path, monkeypatch, on=True):
    s = Settings()
    s.rules_dir = tmp_path / "no-rules"
    s.policy_file = tmp_path / "no-policy.toml"
    s.semgrep = False
    s.agent.borderline_question = on
    s.agent.confirm_fix_label = False
    monkeypatch.setattr(eng, "collect", lambda change, rules, sg, *_: ([], []))
    return s


def fake(*replies, name="fake"):
    f = FakeProvider([{"text": json.dumps(r)} for r in replies], name=name)
    f.direct = True
    return f


ANS_HIGH = {"reached_by": "anyone", "check": "none", "risk": "high"}
ANS_MED = {"reached_by": "privileged", "check": "admin login", "risk": "medium"}


def test_is_borderline():
    assert is_borderline(V(), [V()])
    assert not is_borderline(V("high"), [V("high")])
    assert not is_borderline(V("low", "not_security"), [V("low", "not_security")])
    assert not is_borderline(V("medium", "security_neutral"), [V("medium", "security_neutral")])
    assert is_borderline(V("medium", "security_neutral"), [V("low", "security_neutral"), V("medium", "security_neutral")])
    assert not is_borderline(V("low", "security_neutral"), [V("none"), V("low")])     # never below medium
    assert not is_borderline(None, [None])


def test_a_high_answer_raises_medium_to_high(tmp_path, monkeypatch):
    f = fake(V(), ANS_HIGH)
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "fake", settings(tmp_path, monkeypatch), provider=f)
    assert a["risk_level"] == "high" and a["human_review"] and meta["model_verdict"]["borderline"]["raised"]
    assert len(f.requests) == 2 and "Who can reach" in f.requests[1]["system"]


def test_a_medium_answer_keeps_medium(tmp_path, monkeypatch):
    f = fake(V(), ANS_MED)
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "fake", settings(tmp_path, monkeypatch), provider=f)
    assert a["risk_level"] == "medium" and not meta["model_verdict"]["borderline"]["raised"]


def test_off_by_default_and_not_asked_when_not_borderline(tmp_path, monkeypatch):
    assert Settings().agent.borderline_question is False
    f = fake(V())
    eng.assess_change(Change.from_text(PATCH, "x"), "fake", settings(tmp_path, monkeypatch, on=False), provider=f)
    assert len(f.requests) == 1
    f = fake(V("high"))
    eng.assess_change(Change.from_text(PATCH, "x"), "fake", settings(tmp_path, monkeypatch), provider=f)
    assert len(f.requests) == 1


def test_a_failed_answer_changes_nothing(tmp_path, monkeypatch):
    f = fake(V())                                   # no reply left for the question
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "fake", settings(tmp_path, monkeypatch), provider=f)
    assert a["risk_level"] == "medium" and meta["model_verdict"]["borderline"]["answers"] == [None]


def test_pair_asks_both_models_and_the_higher_answer_counts(tmp_path, monkeypatch):
    a_ = fake(V("medium", "security_neutral"), ANS_MED, name="a")
    b_ = fake(V("low", "security_neutral"), ANS_HIGH, name="b")
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "a+b", settings(tmp_path, monkeypatch),
                                provider=PairProvider([a_, b_]))
    assert len(a_.requests) == 2 and len(b_.requests) == 2
    assert a["risk_level"] == "high" and meta["model_verdict"]["borderline"]["raised"]
