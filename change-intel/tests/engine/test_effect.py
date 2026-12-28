"""Plan step 22.3: a change proven to alter only the form of a refusal withdraws the model's own claim."""

import subprocess
from pathlib import Path

import pytest

from change_intel import effect
from change_intel.change import Change
from change_intel.config import load_settings
from change_intel.engine import assess_change

APP = (Path(__file__).resolve().parents[2] / "demo" / "app" / "app.py").read_text(encoding="utf-8")
API = '            if request.path.startswith("/api/"):\n                return jsonify(error="login required"), 401\n'
LOGIN = '            return redirect("/login")\n'


def rep(a, b, src=APP):
    assert a in src
    return src.replace(a, b, 1)


SAME = {
    "apis path": rep('startswith("/api/")', 'startswith("/apis/")'),
    "message": rep('error="login required"', 'error="please log in"'),
    "403": rep('error="login required"), 401', 'error="login required"), 403'),
    "sign-in page": rep('redirect("/login")', 'redirect("/sign-in")'),
    "branches swapped": rep(API + LOGIN, '            if not request.path.startswith("/api/"):\n                return redirect("/login")\n'
                            '            return jsonify(error="login required"), 401\n'),
    "else": rep(API + LOGIN, API + '            else:\n                return redirect("/login")\n'),
    "always 401": rep(API + LOGIN, '            return jsonify(error="login required"), 401\n'),
    "comment": rep("    @wraps(view)\n", "    # checked first\n    @wraps(view)\n"),
}
DIFFERENT = {
    "anonymous GET let through": rep("if uid is None:\n            if", 'if uid is None and request.method != "GET":\n            if'),
    "API let through": rep(API, API.replace('return jsonify(error="login required"), 401', "return view(*args, **kwargs)")),
    "API not checked": rep("if uid is None:\n            if", 'if uid is None and not request.path.startswith("/api/"):\n            if'),
    "redirect dropped": rep(API + LOGIN, API),
    "check gone": rep("        if uid is None:\n" + API + LOGIN, ""),
    "200": rep('error="login required"), 401', 'error="login required"), 200'),
    "open redirect": rep('redirect("/login")', 'redirect(request.args["next"])'),
    "other host": rep('redirect("/login")', 'redirect("//evil.example/login")'),
    "other page": rep('redirect("/login")', 'redirect("/home")'),
    "leaks a value": rep('error="login required"', "error=str(dict(request.cookies))"),
    "condition with a side effect": rep('request.path.startswith("/api/")', "audit(request.path)"),
    "decorator removed": rep('@login_required\n', ""),
    "redirect redefined": rep('redirect("/login")', 'redirect("/signin")') + "\n\ndef redirect(to):\n    return to\n",
    "syntax error": APP + "\ndef (:\n",
}


@pytest.mark.parametrize("name", SAME)
def test_same_refusals(name):
    assert effect.same_refusals(APP, SAME[name]) and effect.same_refusals(SAME[name], APP)


@pytest.mark.parametrize("name", DIFFERENT)
def test_a_real_difference_is_never_proven_away(name):
    assert not effect.same_refusals(APP, DIFFERENT[name])
    assert not effect.same_refusals(DIFFERENT[name], APP)


def test_dropping_a_second_factor_page_is_a_difference():
    old = "from flask import redirect\ndef f(u):\n    if u.mfa:\n        return redirect('/mfa')\n    return redirect('/home')\n"
    assert not effect.same_refusals(old, old.replace("    if u.mfa:\n        return redirect('/mfa')\n", ""))


def test_a_refusal_in_a_forged_name_or_from_an_unknown_import_is_not_one():
    old = "from helpers import redirect\ndef f(a):\n    if a:\n        return redirect('/login')\n    return redirect('/signin')\n"
    assert not effect.same_refusals(old, old.replace("if a:", "if not a:"))


def repo(tmp_path, files: dict[str, tuple[str | None, str | None]]):
    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True,
                       capture_output=True)
    git("init", "-q", "-b", "main")
    for side in (0, 1):
        for path, texts in files.items():
            p = tmp_path / path
            p.unlink(missing_ok=True)
            if texts[side] is not None:
                p.write_text(texts[side], encoding="utf-8", newline="\n")
        git("add", "-A")
        git("commit", "-q", "-m", "x")
    return Change.from_git(tmp_path, "HEAD~1", "HEAD")


def test_every_file_must_be_proven(tmp_path):
    a = (APP, SAME["apis path"])
    for i, (extra, want) in enumerate([({}, True), ({"b.py": (APP, SAME["message"])}, True), ({"b.py": (None, "x = 1\n")}, False),
                                       ({"b.py": (APP, DIFFERENT["200"])}, False), ({"b.py": ("x = 1\n", None)}, False),
                                       ({"s.yml": ("a: 1\n", "a: 2\n")}, False)]):
        d = tmp_path / str(i)
        d.mkdir()
        assert effect.nothing_differs(repo(d, {"app.py": a, **extra})) is want
    c = Change.from_git(tmp_path / "0", "HEAD~1", "HEAD")
    assert not effect.nothing_differs(Change.from_text(c.diff))          # no old file to compare with: no proof


class Medium:
    """A model that calls any change a medium authentication weakening."""
    name, direct, small = "fake", True, False

    def structured(self, system, messages, schema):
        import json

        from change_intel.llm import Reply
        path = "app.py"
        return Reply(text=json.dumps({
            "what_changed": "the API prefix", "control_touched": "login check", "change_type": "weakens_control",
            "risk_level": "medium", "security_relevant": True, "explanation": "login check changed",
            "categories": [{"name": "authentication", "confidence": 0.9, "evidence": [{"file": path, "lines": "58", "why": "x"}]}],
            "suggested_tests": [{"id": "authn_session_tests", "reason": "x"}]}), usage={"input_tokens": 1, "output_tokens": 1})


@pytest.mark.parametrize("name,risk", [("apis path", "low"), ("anonymous GET let through", "medium")])
def test_the_engine_withdraws_only_what_is_proven(tmp_path, name, risk):
    s = load_settings()
    s.semgrep, s.agent.qa_model = False, False
    a, meta = assess_change(repo(tmp_path, {"app.py": (APP, {**SAME, **DIFFERENT}[name])}), "fake", s, Medium())
    added = {t["id"] for t in a["tests"]["added"]}
    assert a["risk_level"] == risk and ("withdrawn_verdict" in meta) == (risk == "low")
    assert ("authn_session_tests" in added) == (risk == "medium")
    assert {"sast_semgrep", "secrets_gitleaks"} <= set(a["tests"]["baseline"])


def test_a_rule_floor_survives_a_withdrawn_verdict(tmp_path, monkeypatch):
    import change_intel.engine as engine
    sig = {"source": "content", "id": "t", "file": "app.py", "line": 58, "message": "m", "category": "authentication",
           "min_risk": "high", "hint": False}
    monkeypatch.setattr(engine, "collect", lambda *a, **k: ([sig], []))
    s = load_settings()
    s.semgrep, s.agent.qa_model = False, False
    a, _ = assess_change(repo(tmp_path, {"app.py": (APP, SAME["apis path"])}), "fake", s, Medium())
    assert a["risk_level"] == "high" and [c["name"] for c in a["categories"]] == ["authentication"] and a["human_review"]


def test_withdrawing_never_raises_the_model_risk():
    v = {"risk_level": "none", "change_type": "not_security", "categories": [], "suggested_tests": []}
    assert effect.withdraw(v)["risk_level"] == "none" and effect.withdraw({**v, "risk_level": "high"})["risk_level"] == "low"
