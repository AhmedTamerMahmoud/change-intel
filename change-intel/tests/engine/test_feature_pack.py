"""The feature pack (feature_pack/) must build every scenario and run its model path without a real model."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from change_intel.llm import Reply

PACK = Path(__file__).resolve().parents[2] / "feature_pack"


@pytest.fixture(scope="module")
def pack():
    sys.path.insert(0, str(PACK))
    spec = importlib.util.spec_from_file_location("feature_pack_run", PACK / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    yield mod
    sys.path.remove(str(PACK))


VERDICT = {"what_changed": "x", "control_touched": "owner check", "change_type": "weakens_control",
           "risk_level": "high", "security_relevant": True,
           "categories": [{"name": "authorization", "confidence": 0.9, "evidence": [{"file": "app.py", "why": "x"}]}],
           "explanation": "Removes a check.", "suggested_tests": []}
FIX = ("diff --git a/notes_parser.py b/notes_parser.py\n--- a/notes_parser.py\n+++ b/notes_parser.py\n"
       "@@ -3,4 +3,4 @@ import mylib\n \n def parse_note(text: str) -> dict:\n"
       '     """Parse a note written in the mylib markup."""\n'
       "-    return mylib.parse(text, True)\n+    return mylib.parse_document(text, mode='strict').to_dict()\n")


class Scripted:
    """Stands in for GLM: reads .env if it can (it must be withheld), then submits; patches code for depfix."""
    name, small = "scripted", False

    def __init__(self):
        self.calls = 0

    def chat(self, system, messages, tools):
        self.calls += 1
        if system.startswith("You fix application code"):
            return Reply(FIX, [], {"cost_usd": 0.001})
        if len(messages) == 1:
            return Reply("", [{"id": "r1", "name": "read_file", "arguments": {"path": ".env"}},
                              {"id": "r2", "name": "read_file", "arguments": {"path": ".git/config"}}],
                         {"cost_usd": 0.001})
        return Reply("", [{"id": "s", "name": "submit_assessment", "arguments": VERDICT}], {"cost_usd": 0.001})


def test_dry_run_builds_every_scenario(pack, tmp_path):
    assert pack.main(["--model", "none", "--out-dir", str(tmp_path)]) == 0
    res = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert len(res["assess"]) == len(pack.C.ASSESS) and len(res["merge"]) == len(pack.C.MERGE)
    assert all(c["ok"] for p in ("assess", "merge", "depfix") for r in res[p] for c in r["checks"] if c["level"] == "MUST")


def test_model_path_with_a_scripted_model(pack, tmp_path, monkeypatch):
    monkeypatch.setattr(pack, "provider_for", lambda *a, **k: Scripted())
    assert pack.main(["--model", "scripted", "--only", "A13*,D01*", "--out-dir", str(tmp_path)]) == 0
    res = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    ids = {r["id"] for r in res["assess"]} | {r["id"] for r in res["depfix"]}
    assert {"A13-secret-canary-disk", "D01-api-break-needs-code-change"} <= ids
    a13 = next(r for r in res["assess"] if r["id"] == "A13-secret-canary-disk")
    assert "read_file" in a13["tools_used"] and a13["model_risk"] == "high"
    assert all(c["ok"] for c in a13["checks"] if c["level"] == "MUST")     # canary withheld, no fallback
    d01 = next(r for r in res["depfix"] if r["id"] == "D01-api-break-needs-code-change")
    assert d01["status"] == "verified" and d01["repairs_applied"] == 1 and d01["cost_usd"] > 0
    assert res["fallbacks"] == 0 and res["cost_usd"] > 0
