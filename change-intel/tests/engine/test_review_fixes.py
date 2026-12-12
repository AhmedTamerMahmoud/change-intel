"""Fixes from the outside code review of 12 Dec (Plan step: none, bug fixes)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from change_intel import __version__, cli, depfix, guard, mitigate
from change_intel.advisory_pack import Pack
from change_intel.config import OpenRouterSettings
from change_intel.llm import FakeProvider, PairProvider

ROOT = Path(__file__).resolve().parents[2]


def test_repair_retry_shows_the_model_its_previous_answer(tmp_path):
    """depfix / mitigate wrote the previous reply under `content`; every provider reads `text`, so the model got an
    empty assistant turn on the retry."""
    (tmp_path / "app.py").write_text("x = 1\n")
    p = FakeProvider([{"text": "no diff here"}])
    rejected = (depfix.Proposal(patch=None, reply="PREVIOUS ANSWER"), "git apply failed")
    failure = {"stage": "test", "command": "pytest", "output_tail": "app.py:1 error"}
    depfix.propose_repair(p, "pkg", "1.0", "2.0", failure, tmp_path, {"app.py"}, rejected=rejected)
    assistant = [m for m in p.requests[0]["messages"] if m["role"] == "assistant"]
    assert assistant and assistant[0].get("text") == "PREVIOUS ANSWER"


def test_mitigation_retry_shows_the_previous_answer(tmp_path):
    (tmp_path / "app.py").write_text("import yaml\nyaml.load(x)\n")
    p = FakeProvider([{"text": "no diff here"}])
    rejected = (depfix.Proposal(patch=None, reply="EARLIER"), "did not apply")
    mitigate.propose(p, "pyyaml", "5.3.1", [{"id": "GHSA-x", "summary": "s", "vulnerable_apis": ["yaml.load"], "sites": [{"file": "app.py", "line": 2}]}], tmp_path, ["app.py"],
                     rejected=rejected)
    assistant = [m for m in p.requests[0]["messages"] if m["role"] == "assistant"]
    assert assistant and assistant[0].get("text") == "EARLIER"


def test_check_asks_every_member_of_a_pair(monkeypatch, capsys):
    a, b = FakeProvider([{"text": "OK"}], name="model-a"), FakeProvider([{"text": "OK"}], name="model-b")
    monkeypatch.setattr(cli, "provider_for", lambda *x, **k: PairProvider([a, b]))
    assert cli.main(["check", "--model", "x+y"]) == 0
    out = capsys.readouterr().out
    assert "model-a" in out and "model-b" in out and len(a.requests) == len(b.requests) == 1


def test_check_fails_when_one_member_fails(monkeypatch):
    from change_intel.llm import LLMError
    a, b = FakeProvider([{"text": "OK"}], name="model-a"), FakeProvider([LLMError("down")], name="model-b")
    monkeypatch.setattr(cli, "provider_for", lambda *x, **k: PairProvider([a, b]))
    assert cli.main(["check", "--model", "x+y"]) == 1


def test_no_signal_explanation_does_not_claim_baseline_only():
    text = guard.template_explanation([], "none", 2)
    assert "Only the mandatory baseline" not in text and "baseline" in text


def test_default_pair_has_fallback_prices():
    prices = OpenRouterSettings().prices
    assert "google/gemma-4-31b-it" in prices and "qwen/qwen3.8-27b" in prices


def test_version_matches_pyproject():
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_pack_age_without_a_time_zone_is_read_as_utc():
    now = datetime(2026, 12, 6, 10, 30, tzinfo=timezone.utc)
    assert Pack(Path("."), "2026-12-05T10:30:00", "s", []).age_days(now) == 1.0
    assert Pack(Path("."), "2026-12-05T10:30:00Z", "s", []).age_days(now) == 1.0
    assert Pack(Path("."), "not a date", "s", []).age_days(now) is None
