"""Thinking for the security question (plan steps 26.1, 26.3): only for the models listed, and never a reason for a rules-only fallback."""

import json

import pytest

from change_intel.agent import Assessor
from change_intel.change import Change
from change_intel.config import POLICY_FILE, AgentSettings
from change_intel.engine import _writers
from change_intel.llm import LLMError, PairProvider, Reply
from change_intel.policy import load_catalogue

PATCH = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,1 @@
-@login_required
 def notes():
"""


class P:
    direct, small, name = True, False, "p"

    def __init__(self, thinks):
        self.thinks, self.calls = thinks, []

    def _r(self, text):
        return Reply(text, [], {"input_tokens": 1, "output_tokens": 1}, None, "end_turn")

    def structured(self, system, messages, schema):
        self.calls.append("plain")
        return self._r(json.dumps({"from": "plain"}))

    def structured_thinking(self, system, messages, schema):
        self.calls.append("think")
        if isinstance(self.thinks, Exception):
            raise self.thinks
        return self._r(self.thinks)


def _ask(thinks, step="verdict", on=True, model="other"):
    p = P(thinks)
    p.model = model
    a = Assessor(p, Change.from_text(PATCH, "x"), [], load_catalogue(POLICY_FILE), AgentSettings(security_thinking=on))
    return p.calls, json.loads(a._structured("s", [{"role": "user", "content": "m"}], {}, step).text), a


def test_by_default_only_the_third_voice_thinks():
    assert _ask('{"from": "think"}', on=False)[0] == ["plain"]
    listed = AgentSettings().security_thinking
    assert listed == ["qwen/qwen4-35b-a3b"]
    assert _ask('{"from": "think"}', on=listed)[0] == ["plain"]               # a model that is not on the list
    assert _ask('{"from": "think"}', on=listed, model=listed[0])[0] == ["think"]


def test_in_a_group_each_member_is_looked_up_by_its_own_name():
    a, b = P('{"from": "think"}'), P('{"from": "think"}')
    a.model, b.model = "google/gemma-4-31b-it", "qwen/qwen4-35b-a3b"
    group, seen = PairProvider([a, b]), []
    for i in (0, 1):
        PairProvider.member(i)
        try:
            seen.append(Assessor(group, Change.from_text(PATCH, "x"), [], load_catalogue(POLICY_FILE), AgentSettings()).think)
        finally:
            PairProvider.member(None)
    assert seen == [False, True]


def test_a_third_voice_writes_no_qa_or_pentest_text():
    three = PairProvider([P(""), P(""), P("")])
    assert _writers(three, AgentSettings()) == 2 and _writers(PairProvider([P(""), P("")]), AgentSettings()) == 2
    assert _writers(P(""), AgentSettings()) == 0


def test_the_verdict_thinks_and_the_notes_do_not():
    calls, answer, a = _ask('{"from": "think"}')
    assert calls == ["think"] and answer == {"from": "think"} and a.trace[-1]["thinking"] is True
    assert _ask('{"from": "think"}', step="note_1")[0] == ["plain"]


@pytest.mark.parametrize("bad", [LLMError("timeout"), "", "[1]", '{"cut'])
def test_thinking_that_fails_is_asked_again_without_it(bad):
    calls, answer, a = _ask(bad)
    assert calls == ["think", "plain"] and answer == {"from": "plain"} and any("thinking_failed" in t for t in a.trace)
