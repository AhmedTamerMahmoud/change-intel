"""Two models together (plan step 9): adds-only merge of verdicts and the engine's `A+B` model string."""

from __future__ import annotations

import json

import pytest

from change_intel import engine as eng
from change_intel import ensemble
from change_intel.change import Change
from change_intel.config import Settings
from change_intel.llm import FakeProvider, LLMError, PairProvider, provider_for
from change_intel.policy import Catalogue, TestSpec

PATCH = """diff --git a/app/views.py b/app/views.py
--- a/app/views.py
+++ b/app/views.py
@@ -1,3 +1,3 @@
 def search():
-    rows = db.execute("SELECT * FROM t WHERE n = %s", (q,))
+    rows = db.execute("SELECT * FROM t WHERE n = '" + q + "'")
"""


def V(risk="medium", ct="security_neutral", cats=(), tests=(), rel=True, **kw):
    return {"security_relevant": rel, "risk_level": risk, "change_type": ct, "explanation": f"{ct} {risk}",
            "what_changed": f"wc {ct}", "control_touched": f"ctl {ct}",
            "categories": [{"name": n, "confidence": c, "evidence": [{"file": "a.py", "lines": "1", "why": n}]}
                           for n, c in cats],
            "suggested_tests": [{"id": t, "reason": ""} for t in tests], **kw}


def test_split():
    assert ensemble.split("openrouter:a/b+openrouter:c/d") == ["openrouter:a/b", "openrouter:c/d"]
    assert ensemble.split("qwen3:8b") == ["qwen3:8b"]
    assert ensemble.split("a+ +b") == ["a", "b"]


def test_merge_takes_the_higher_risk_stronger_type_and_union():
    a = V("low", "security_neutral", [("data_access", 0.9)], ["t1"], rel=False)
    b = V("high", "weakens_control", [("data_access", 0.7), ("input_handling", 0.95)], ["t1", "t2"])
    m = ensemble.merge_verdicts([a, b])
    assert m["risk_level"] == "high" and m["change_type"] == "weakens_control" and m["security_relevant"]
    assert {c["name"]: c["confidence"] for c in m["categories"]} == {"data_access": 0.9, "input_handling": 0.95}
    assert len(next(c for c in m["categories"] if c["name"] == "data_access")["evidence"]) == 2
    assert [t["id"] for t in m["suggested_tests"]] == ["t1", "t2"]
    assert m["what_changed"] == "wc weakens_control"           # text from the winning verdict


def test_merge_never_lower_than_either():
    for ra, rb in (("none", "critical"), ("critical", "none"), ("medium", "medium")):
        m = ensemble.merge_verdicts([V(ra), V(rb)])
        assert m["risk_level"] == max(ra, rb, key=["none", "low", "medium", "high", "critical"].index)


def test_merge_with_failures():
    assert ensemble.merge_verdicts([None, None]) is None
    only = V("high", "security_fix")
    assert ensemble.merge_verdicts([None, only]) == only


def test_merge_fix_label_dropped():
    a = V("medium", "security_neutral", fix_label_dropped="names no control")
    b = V("medium", "security_fix")
    assert "fix_label_dropped" not in ensemble.merge_verdicts([a, b])
    c = V("low", "not_security")
    assert ensemble.merge_verdicts([a, c])["fix_label_dropped"] == "names no control"


# ------------------------------------------------------------------ the engine with two models

def _catalogue() -> Catalogue:
    return Catalogue(("sast_semgrep",), {"sast_semgrep": TestSpec("sast_semgrep", (), "none"),
                                         "sast_semgrep_deep": TestSpec("sast_semgrep_deep",
                                                                       ("data_access", "input_handling"), "medium",
                                                                       "deep")}, "test")


@pytest.fixture
def pair(tmp_path, monkeypatch):
    s = Settings()
    s.rules_dir = tmp_path / "no-rules"
    s.policy_file = tmp_path / "no-policy.toml"
    s.semgrep = False
    monkeypatch.setattr(eng, "load_catalogue", lambda p: _catalogue())
    monkeypatch.setattr(eng, "collect", lambda change, rules, sg, *_: ([], []))
    made: dict[str, FakeProvider] = {}

    def install(replies: dict):
        def one(name):
            if isinstance(replies[name], Exception):
                raise replies[name]
            p = FakeProvider(replies[name], name=name)
            p.direct = True
            made[name] = p
            return p

        def fake_for(model, *a, **k):
            names = ensemble.split(model)
            if len(names) == 1:
                return one(names[0])
            members = []
            for n in names:
                try:
                    members.append(one(n))
                except LLMError:
                    pass
            return PairProvider(members) if len(members) > 1 else (members[0] if members else None)
        monkeypatch.setattr(eng, "provider_for", fake_for)
        return made
    return s, install


def _answer(**kw) -> dict:
    base = {"what_changed": "query built by concatenation", "control_touched": "parameterised query removed",
            "change_type": "weakens_control", "risk_level": "high", "security_relevant": True,
            "categories": [{"name": "data_access", "confidence": 0.9,
                            "evidence": [{"file": "app/views.py", "lines": "2", "why": "concatenated SQL"}]}],
            "explanation": "SQL built from input.", "suggested_tests": []}
    return {"text": json.dumps(base | kw)}


def test_engine_runs_both_models_and_merges(pair):
    s, install = pair
    made = install({"a": [_answer(risk_level="medium")],
                    "b": [_answer(categories=[{"name": "input_handling", "confidence": 0.95, "evidence": [
                        {"file": "app/views.py", "lines": "2", "why": "input reaches SQL"}]}])]})
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "a+b", s)
    assert len(made["a"].requests) == 1 and len(made["b"].requests) == 1
    assert a["model"] == "a+b" and a["risk_level"] == "high"
    assert {c["name"] for c in a["categories"]} == {"data_access", "input_handling"}
    assert [m["model"] for m in meta["models"]] == ["a", "b"] and meta["model_verdict"]["risk_level"] == "high"
    assert not a["errors"]


def test_engine_one_model_failing_keeps_the_other(pair):
    s, install = pair
    install({"a": [LLMError("down"), LLMError("down")], "b": [_answer()]})
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "a+b", s)
    assert meta["model_verdict"] is not None and a["risk_level"] == "high"
    assert any(e.startswith("a: ") for e in a["errors"])


def test_engine_both_failing_is_rules_only(pair):
    s, install = pair
    install({"a": [LLMError("down")] * 2, "b": [LLMError("down")] * 2})
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "a+b", s)
    assert meta.get("model_verdict") is None and a["human_review"]


class Recorder:
    """Like the feature pack's recorder: wraps a provider and keeps every text sent."""

    def __init__(self, inner):
        self._inner = inner
        self.sent: list[str] = []
        self.structured = self._structured

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _structured(self, system, messages, schema):
        self.sent.append(json.dumps(messages))
        return self._inner.structured(system, messages, schema)


def test_a_wrapped_pair_runs_both_models_and_the_wrapper_sees_every_call(pair):
    """Feature-pack bug (22 Nov): suites build the provider themselves and wrap it; 'a+b' reached OpenRouter as one
    model id. provider_for now returns a PairProvider, and a wrapper around it sees both models' requests."""
    s, install = pair
    made = install({"a": [_answer(risk_level="medium")], "b": [_answer()]})
    rec = Recorder(eng.provider_for("a+b"))
    a, meta = eng.assess_change(Change.from_text(PATCH, "x"), "a+b", s, provider=rec)
    assert len(rec.sent) == 2 and len(made["a"].requests) == 1 and len(made["b"].requests) == 1
    assert a["risk_level"] == "high" and [m["model"] for m in meta["models"]] == ["a", "b"]


def test_provider_for_builds_a_pair_and_code_writers_get_the_first_model(monkeypatch):
    from change_intel.config import AnthropicSettings, OllamaSettings, OpenRouterSettings
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    p = provider_for("openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b", OllamaSettings(),
                     AnthropicSettings(), OpenRouterSettings())
    assert isinstance(p, PairProvider) and p.pair_size == 2
    assert p.name == "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b"
    assert p.model == "google/gemma-4-31b-it" and p.direct      # outside a member context: the first model
    PairProvider.member(1)
    try:
        assert p.name == "openrouter:qwen/qwen3.8-27b" and p.model == "qwen/qwen3.8-27b"
    finally:
        PairProvider.member(None)
