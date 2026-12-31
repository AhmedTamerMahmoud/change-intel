"""Thinking for the security question (plan step 26.1): off by default, and never a reason for a rules-only fallback."""

import json

import pytest

from change_intel.agent import Assessor
from change_intel.change import Change
from change_intel.config import POLICY_FILE, AgentSettings
from change_intel.llm import LLMError, Reply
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


def _ask(thinks, step="verdict", on=True):
    p = P(thinks)
    a = Assessor(p, Change.from_text(PATCH, "x"), [], load_catalogue(POLICY_FILE), AgentSettings(security_thinking=on))
    return p.calls, json.loads(a._structured("s", [{"role": "user", "content": "m"}], {}, step).text), a


def test_off_by_default():
    assert AgentSettings().security_thinking is False
    assert _ask('{"from": "think"}', on=False)[0] == ["plain"]


def test_the_verdict_thinks_and_the_notes_do_not():
    calls, answer, a = _ask('{"from": "think"}')
    assert calls == ["think"] and answer == {"from": "think"} and a.trace[-1]["thinking"] is True
    assert _ask('{"from": "think"}', step="note_1")[0] == ["plain"]


@pytest.mark.parametrize("bad", [LLMError("timeout"), "", "[1]", '{"cut'])
def test_thinking_that_fails_is_asked_again_without_it(bad):
    calls, answer, a = _ask(bad)
    assert calls == ["think", "plain"] and answer == {"from": "plain"} and any("thinking_failed" in t for t in a.trace)
