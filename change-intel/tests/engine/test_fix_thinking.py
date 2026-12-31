"""Thinking before a code change is written (plan step 26.6): off by default, and never the reason a fix is lost."""

from types import SimpleNamespace

import pytest

from change_intel.config import OpenRouterSettings
from change_intel.llm import LLMError, Reply, write_code


class P:
    def __init__(self, thinks, on=True):
        self.cfg, self.thinks, self.calls = SimpleNamespace(fix_thinking=on), thinks, []

    def chat(self, system, messages, tools):
        self.calls.append("plain")
        return Reply("plain")

    def chat_thinking(self, system, messages):
        self.calls.append("think")
        if isinstance(self.thinks, Exception):
            raise self.thinks
        return self.thinks


def test_off_by_default():
    p = P(Reply("t"), on=False)
    assert OpenRouterSettings().fix_thinking is False and write_code(p, "s", []).text == "plain" and p.calls == ["plain"]


def test_a_provider_without_thinking_is_asked_plainly():
    assert write_code(SimpleNamespace(chat=lambda s, m, t: Reply("x")), "s", []).text == "x"


def test_thinking_answers():
    p = P(Reply("t", stop="stop"))
    assert write_code(p, "s", []).text == "t" and p.calls == ["think"]


@pytest.mark.parametrize("bad", [LLMError("timeout"), Reply(""), Reply("half a file", stop="length")])
def test_failed_empty_or_cut_thinking_is_asked_again_plainly(bad):
    p = P(bad)
    assert write_code(p, "s", []).text == "plain" and p.calls == ["think", "plain"]
