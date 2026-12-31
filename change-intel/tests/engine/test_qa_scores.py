"""Plan step 25.8: the panel's scores set the QA level, the text is written after, and only when a test is needed."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from change_intel import engine, qa_model
from change_intel.change import Change
from change_intel.config import Settings
from change_intel.llm import OpenRouterProvider, PairProvider, Reply

DIFF = """diff --git a/app/cart.py b/app/cart.py
--- a/app/cart.py
+++ b/app/cart.py
@@ -1,3 +1,3 @@
 def page_size():
-    return 10
+    return 25
 # end
"""
TEXT = {"a_what_changed": {"a_changed_line": "return 25", "b_before": "Ten rows.", "c_after": "Twenty five rows."},
        "b_user_consequence": "A longer list.", "c_affected": [], "d_level_reason": "People see a longer list.", "e_level": "none",
        "f_hotspots": [{"a_file": "app/cart.py", "b_changed_line": "return 25", "c_journey": "browse", "d_rule": "C5",
                        "e_if_wrong": "Rows are missing.", "f_setup": [], "h_recheck": [],
                        "g_steps": [{"a_do": "Open the list", "b_expect": "25 rows", "c_fails": "10 rows"}]}], "g_questions": []}
_DIR = Path(tempfile.mkdtemp())


def change():
    (_DIR / "c.patch").write_text(DIFF)
    return Change.from_diff(_DIR / "c.patch", change_id="c")


RULES_NONE = {"level": "none", "reasons": [], "hotspots": []}


@pytest.fixture
def run(monkeypatch):
    """run(scores per model, rules' answer, **settings) -> (manual_qa, meta, errors, calls)."""
    monkeypatch.setenv("OPENROUTER_API_KEY", "x")

    def go(scores, rules=RULES_NONE, text=TEXT, models=("google/gemma-4-31b-it", "qwen/qwen3.8-27b"), **cfg):
        calls = []

        def fake(self, system, messages, schema):
            kind = "score" if "need" in str(schema) else "text"
            calls.append((kind, self.model, system))
            if kind == "text":
                return Reply(json.dumps(text), [], {"input_tokens": 1, "output_tokens": 1, "cost_usd": 0.001}, None, "stop")
            v = scores.get(self.model)
            body = "broken" if v is None else json.dumps({
                "a_before_after": "x", "b_who_sees_it": "x", "c_case_for": "x", "d_case_against": "nobody sees it.",
                "e_rule": "C5", "f_need": v[0], "g_must": v[1]})
            return Reply(body, [], {"input_tokens": 1, "output_tokens": 1, "cost_usd": 0.001}, None, "stop")
        monkeypatch.setattr(OpenRouterProvider, "structured_thinking", fake)
        s = Settings()
        s.agent.qa_need_at, s.agent.qa_must_at = 40, 65
        for k, v in cfg.items():
            setattr(s.agent, k, v)
        pair = PairProvider([OpenRouterProvider(m, s.openrouter) for m in models])
        meta, errors = {}, []
        out = engine._qa_model(pair, change(), [], dict(rules), meta, errors,
                               s.agent.qa_model_max_level, s.agent, s.openrouter)
        return out, meta, errors, calls
    return go


def panel(*v):
    return dict(zip(("google/gemma-4-31b-it", "qwen/qwen3.8-27b", "qwen/qwen4-35b-a3b"), v))


def test_low_scores_mean_no_test_and_no_text_is_paid_for(run):
    out, meta, errors, calls = run(panel((10, 0), (30, 5), (20, 0)))
    assert out["level"] == "none" and out["hotspots"] == [] and out["story"]["why"] == "Nobody sees it."
    assert [c[0] for c in calls] == ["score"] * 3 and not errors
    assert meta["qa_scores"]["need"] == 20 and meta["usage"]["cost_usd"] == 0.003


def test_the_average_decides_and_an_answer_that_argues_still_gives_the_places(run):
    out, _, _, calls = run(panel((90, 20), (20, 0), (50, 10)))
    assert out["level"] == "consider"                                       # one doubter no longer silences the others
    assert out["hotspots"][0]["file"] == "app/cart.py" and out["hotspots"][0]["plan"]["steps"]
    assert all("already decided" in c[2] for c in calls if c[0] == "text")


def test_the_cap_holds_and_the_rules_level_is_never_lowered(run):
    high = panel((100, 100), (100, 100), (100, 100))
    assert run(high, qa_model_max_level="consider")[0]["level"] == "consider"
    assert run(high, qa_model_max_level="required")[0]["level"] == "required"
    rules = {"level": "required", "reasons": [{"rule": "r", "label": "R3", "level": "required", "why": "w"}], "hotspots": []}
    assert run(panel((0, 0), (0, 0), (0, 0)), rules)[0]["level"] == "required"


def test_one_failed_model_is_recorded_two_fall_back_to_the_old_way(run):
    out, meta, errors, _ = run(panel((90, 0), None, (90, 0)))
    assert out["level"] == "consider" and len(errors) == 1 and "qwen3.8" in errors[0]
    out, meta, errors, calls = run(panel((90, 0), None, None))
    assert "qa_scores" not in meta and any(c[0] == "text" for c in calls) and out["level"] == "none"


def test_a_level_without_a_place_gets_the_changed_file(run):
    out, *_ = run(panel((90, 0), (90, 0), (90, 0)), text={**TEXT, "f_hotspots": []})
    assert out["level"] == "consider" and out["hotspots"][0]["file"] == "app/cart.py" and out["hotspots"][0]["what_to_test"] == []


def test_other_models_are_never_scored_with_these_cut_offs(run):
    _, meta, _, calls = run(panel((90, 0)), models=("z-ai/glm-4.7", "google/gemma-4-31b-it"))
    assert "qa_scores" not in meta and not any(c[0] == "score" for c in calls)
    _, _, _, calls = run(panel((90, 0)), qa_panel={})
    assert not any(c[0] == "score" for c in calls)


def test_scores_out_of_range_or_not_numbers_are_refused():
    class P:
        def structured(self, *a):
            return Reply(json.dumps({"f_need": 140, "g_must": True}), [], {}, None, "stop")
    d, _, err = qa_model.score(P(), change(), [])
    assert d is None and "usable" in err
