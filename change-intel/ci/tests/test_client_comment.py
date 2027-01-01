"""ci/client_comment.py: the PR comment of the client pipeline."""

from __future__ import annotations

import hashlib
import json
import tomllib
from pathlib import Path

from conftest import CI_DIR, load_fixture

import client_catalogue
import client_comment

EXAMPLE = CI_DIR / "client-catalogue.example.toml"
GOOD = """
schema = 1
[settings]
baseline = ["gitleaks"]
[jobs.gitleaks]
results = "gitleaks.sarif"
[jobs.zap]
format = "exit"
"""


def cat():
    return client_catalogue.parse(tomllib.loads(GOOD))


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def sarif(n: int) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}},
                                          "results": [{"ruleId": f"r{i}", "message": {"text": "m"}}
                                                      for i in range(n)]}]}


def setup_run(tmp_path, assessment: dict, *, merge=None, deps=None, gate=None, sarif_n=0):
    """A run's artifacts and `needs` as the comment jobs see them."""
    res = tmp_path / "results"
    dec = res / "change-intel-decision"
    dec.mkdir(parents=True)
    a = dec / "assessment.json"
    a.write_text(json.dumps(assessment), encoding="utf-8")
    needs = {"decide": {"result": "success", "outputs": {"handover": f"assessment.json={sha(a)}"}}}
    g = res / "change-intel-result-gitleaks"
    g.mkdir()
    (g / "gitleaks.sarif").write_text(json.dumps(sarif(sarif_n)), encoding="utf-8")
    needs["gitleaks"] = {"result": "success", "outputs": {"result-sha256": sha(g / "gitleaks.sarif")}}
    needs["zap"] = {"result": "success"}
    checks = []
    for job, name, rep in (("change-intel-merge", "merge.json", merge), ("change-intel-deps", "dependencies.json", deps)):
        d = res / job
        d.mkdir()
        rep = rep if rep is not None else {"review_required": False, "reasons": []}
        (d / name).write_text(json.dumps(rep), encoding="utf-8")
        needs[job] = {"result": "success", "outputs": {"result-sha256": sha(d / name)}}
        checks.append(f"{job}={d / name}")
    if gate:
        needs["gate"] = {"result": gate}
        needs["human-review"] = {"result": "success"}
    return a, needs, checks


def run(tmp_path, a, needs, checks, catalogue=None):
    out = tmp_path / "comment.md"
    cpath = tmp_path / "catalogue.toml"
    cpath.write_text(catalogue or GOOD, encoding="utf-8")
    argv = ["--catalogue", str(cpath), "--assessment", str(a), "--needs-json", json.dumps(needs),
            "--results", str(tmp_path / "results"), "--require-fingerprints", "--out", str(out),
            "--run-url", "https://github.com/o/r/actions/runs/1"]
    for c in checks:
        argv += ["--check", c]
    assert client_comment.main(argv) == 0
    return out.read_text(encoding="utf-8")


def test_early_comment_shows_decision_and_waits_for_gate(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("high.json"))
    text = run(tmp_path, a, needs, checks)
    assert text.startswith(client_comment.MARKER)
    assert "High risk: someone must approve this change before it merges" in text
    assert "waiting for the security checks and an approval" in text
    assert "| `gitleaks` | baseline |" in text and "| `zap` | optional |" in text
    assert "### Merge check" in text and "### Dependencies" in text
    assert "Result of every check" not in text                           # the gate has not run yet
    assert "[workflow run](https://github.com/o/r/actions/runs/1)" in text


def test_final_comment_has_the_gate_table_and_result(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"), gate="success")
    text = run(tmp_path, a, needs, checks)
    assert "✅ **Passed:** every security check this change needs is green." in text
    assert "Result of every check" in text and "| `gitleaks` | baseline | passed | 0 | ✅ |" in text


def test_final_comment_reports_a_failed_gate(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"), gate="failure", sarif_n=2)
    text = run(tmp_path, a, needs, checks)
    assert "❌ **Not ready to merge.** To fix:" in text and "`gitleaks` found 2 problems" in text
    assert "| `gitleaks` | baseline | findings | 2 | ❌ |" in text


def test_a_replaced_assessment_is_never_shown(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("high.json"))
    forged = load_fixture("none.json")
    forged["explanation"] = "FORGED all fine"
    a.write_text(json.dumps(forged), encoding="utf-8")       # a job running the PR's code replaced the artifact
    text = run(tmp_path, a, needs, checks)
    assert "FORGED" not in text
    assert "not the file decide wrote" in text
    assert "Critical risk: someone must approve this change before it merges" in text   # no trusted assessment: fail safe


def test_a_replaced_check_report_is_not_shown(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"))
    p = Path(checks[1].split("=", 1)[1])
    p.write_text(json.dumps({"review_required": False, "reasons": [], "report": {"packages": [], "notes": ["EVIL"]}}),
                 encoding="utf-8")
    text = run(tmp_path, a, needs, checks)
    assert "EVIL" not in text and "Report not shown" in text


def test_check_reports_render_like_our_pipeline(tmp_path):
    merge = {"review_required": True, "reasons": ["base branch now: [high] logic: x"],
             "pairs": [{"label": "base branch now", "ref": "r", "required": True, "error": None,
                        "report": {"clean_merge": True, "verdict": "conflict", "risk_level": "high",
                                   "findings": [{"severity": "high", "kind": "logic", "title": "auth removed",
                                                 "evidence": [{"file": "app.py", "line": 3}]}]}}]}
    deps = {"review_required": True, "reasons": ["pyyaml 5.3.1"], "error": None,
            "report": {"status": "ok", "checked": 3, "checked_transitive": 1, "notes": [],
                       "packages": [{"package": "pyyaml", "version": "5.3.1", "ecosystem": "PyPI", "changed": True,
                                     "advisories": 2, "verdict": "reachable", "sites": ["app.py:191"]}]}}
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"), merge=merge, deps=deps)
    text = run(tmp_path, a, needs, checks)
    assert "auth removed" in text and "`app.py:3`" in text
    assert "| pyyaml | 5.3.1 | yes | 2 | yes |" in text


def test_hostile_text_is_inert(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("hostile_text.json"))
    text = run(tmp_path, a, needs, checks)
    body = text.split("\n", 1)[1]
    assert "<script" not in body.lower() and "<img" not in body.lower()
    assert "](http" not in body.replace("[workflow run](https://github.com/o/r/actions/runs/1)", "")


def test_a_failed_decide_is_a_warning(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"))
    needs["decide"]["result"] = "failure"
    text = run(tmp_path, a, needs, checks)
    assert "did not succeed" in text


def test_skipped_checks_are_left_out(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"))
    needs.pop("change-intel-merge")
    text = run(tmp_path, a, needs, checks)
    assert "### Merge check" not in text and "### Dependencies" in text


def test_the_example_catalogue_renders(tmp_path):
    a, needs, checks = setup_run(tmp_path, load_fixture("medium.json"))
    text = run(tmp_path, a, needs, checks, catalogue=EXAMPLE.read_text(encoding="utf-8"))
    assert "### Security checks" in text


def test_mode_line_follows_the_decision(tmp_path, monkeypatch):
    """Once selection is enforced (plan step 14.4) the comment must not claim that every job runs."""
    import dataclasses
    real = client_comment.decide
    monkeypatch.setattr(client_comment, "decide", lambda *a, **k: dataclasses.replace(real(*a, **k), mode="enforce"))
    a, needs, checks = setup_run(tmp_path, load_fixture("high.json"))
    text = run(tmp_path, a, needs, checks)
    assert "every job in the catalogue runs" not in text and "Would the selection rule" not in text
    assert "Mode **enforce**: the jobs chosen for this change run" in text and "| Job | Kind | Why |" in text


def test_enforce_mode_lists_skipped_jobs(tmp_path):
    """Plan step 14.4: a job left out is listed as skipped, never silently missing from the table."""
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"))
    text = run(tmp_path, a, needs, checks,
               catalogue=GOOD + '[jobs.snyk]\nresults = "snyk.sarif"\ncategories = ["dependencies"]\n')
    assert "Mode **enforce**" in text and "every job in the catalogue runs" not in text
    assert "| `snyk` | optional | Not chosen: nothing in this change calls for it |" in text
    assert "| `zap` | optional | The catalogue does not say when it is needed, so it always runs |" in text          # nothing to choose it by: it runs


def _post_step(job: str) -> str:
    import yaml
    wf = yaml.safe_load((CI_DIR / "github" / "client-pipeline-example.yml").read_text(encoding="utf-8"))
    return next(s for s in wf["jobs"][job]["steps"] if s.get("name") == "Post or update the comment")["run"]


import pytest  # noqa: E402


@pytest.mark.parametrize("job", ["change-intel-comment", "change-intel-comment-final"])
@pytest.mark.parametrize("ids, want", [("", "POST"), ("11", "PATCH 11"), ("11\n12\n" + "13\n" * 50000, "PATCH 11")])
def test_post_step_finds_its_comment_without_sigpipe(tmp_path, job, ids, want):
    """The real step under `set -euo pipefail`, with gh as a shell function: many marker comments (a long --paginate
    output) must not end the step with SIGPIPE, as `| head -n 1` could (the same bug as #79)."""
    import os
    import shutil
    import subprocess
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    run_text = _post_step(job)
    assert "head -n" not in run_text
    posix = lambda p: str(p).replace("\\", "/")
    (tmp_path / "ids.txt").write_text(ids, encoding="utf-8")
    calls = tmp_path / "calls.txt"
    script = ('gh() { if [ "$1 $2" = "api -X" ]; then echo "$3 ${4##*/}" >> "$CALLS"; '
              'else cat "$IDS"; fi; }\n' + run_text)
    env = {**os.environ, "RUNNER_TEMP": posix(tmp_path), "REPO": "o/r", "PR_NUMBER": "5", "GH_TOKEN": "t",
           "IDS": posix(tmp_path / "ids.txt"), "CALLS": posix(calls)}
    r = subprocess.run([bash, "-c", "set -euo pipefail\n" + script], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    got = calls.read_text(encoding="utf-8").split()
    assert got[0] == want.split()[0]
    if want.startswith("PATCH"):
        assert got[1] == want.split()[1]


def test_ast_rules_not_run_is_noted(tmp_path):
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "ast_rules": "not installed"})
    text = run(tmp_path, a, needs, checks)
    assert "Semgrep's code rules did not run (not installed)" in text


@pytest.mark.parametrize("state", ["ran", "off", None])
def test_ast_rules_ran_or_off_adds_no_note(tmp_path, state):
    fixture = load_fixture("none.json")
    if state:
        fixture["ast_rules"] = state
    a, needs, checks = setup_run(tmp_path, fixture)
    assert "code rules did not run" not in run(tmp_path, a, needs, checks)


def test_manual_pentest_section(tmp_path):
    mp = {"level": "required", "reasons": [{"rule": "authz-logic", "level": "required", "why": "Authz changed."}],
          "hotspots": [{"file": "shop/app.py", "lines": "43", "function": "get_order", "area": "authorization",
                        "why": "w", "what_to_try": ["another user's order by id"], "rule": "authz-logic"}]}
    a, needs, checks = setup_run(tmp_path, {**load_fixture("high.json"), "manual_pentest": mp})
    text = run(tmp_path, a, needs, checks)
    assert "### Manual penetration test" in text and "Yes, a security tester should try to break this" in text
    assert "**In `get_order`** <sub>(shop/app.py:43)</sub>, try:\n\n- Another user's order by id" in text


def test_no_pentest_section_when_none(tmp_path):
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"),
                                             "manual_pentest": {"level": "none", "reasons": [], "hotspots": []}})
    assert "Manual penetration test" not in run(tmp_path, a, needs, checks)


QA = {"level": "required",
      "reasons": [{"rule": "calculation", "label": "R3", "level": "required", "why": "A business calculation changed."}],
      "hotspots": [{"file": "shop/checkout.py", "lines": "40-48", "function": "order_total",
                    "journey": "Customer completes an order", "why": "A business calculation changed.",
                    "what_to_test": [{"scenario": "Run checkout with a discount.", "expected": "Totals agree."},
                                     {"scenario": "Remove the discount.", "expected": "The total updates."}],
                    "rule": "calculation"}]}


def test_manual_qa_section(tmp_path):
    """Plan step 19.4: the journeys, where, and scenarios with expected results; advice only."""
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": QA})
    text = run(tmp_path, a, needs, checks)
    assert "### Manual QA" in text and "Yes, have someone test this by hand" in text and "does not block the merge" in text
    assert "**Customer completes an order**: A business calculation changed." in text
    assert "shop/checkout.py:40-48 (`order_total`)" in text
    assert "1. Run checkout with a discount.\n   - You should see: Totals agree." in text


def test_manual_qa_shows_at_most_three_journeys(tmp_path):
    spots = [{**QA["hotspots"][0], "journey": f"Journey {i}", "file": f"f{i}.py", "rule": f"r{i}"} for i in range(5)]
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": {**QA, "hotspots": spots}})
    text = run(tmp_path, a, needs, checks)
    assert "**Journey 2**" in text and "**Journey 3**" not in text and "2 more in the assessment" in text


def test_manual_qa_text_is_escaped(tmp_path):
    bad = {**QA["hotspots"][0], "journey": "x | <script>", "what_to_test": [{"scenario": "a|b", "expected": "`c`"}]}
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": {**QA, "hotspots": [bad]}})
    text = run(tmp_path, a, needs, checks)
    assert "<script>" not in text


STORY = {"before": "Logging out ended the session.", "after": "Logging out only clears `sid`.", "file": "app.py", "line": 9,
         "consequence": "c", "why": "The old session still works.", "questions": ["Was this intended?"],
         "affected": [{"who": "Every user", "workflow": "logging out", "effect": "stays logged in", "file": "app.py", "line": 9}]}
PLAN = {"setup": ["A user"], "steps": [{"do": "Log out.", "expect": "The home page.", "broken_if": "The notes still open."}],
        "recheck": ["Log in again"]}


def test_manual_qa_reads_like_a_tester_wrote_it(tmp_path):
    """Plan step 25.3: verdict, what changed, who notices, exact steps; a rule's general advice does not bury them."""
    mq = {**QA, "story": STORY, "hotspots": [QA["hotspots"][0], {**QA["hotspots"][0], "file": "app.py", "journey": "Logging out",
                                                                 "plan": PLAN}]}
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": mq})
    text = run(tmp_path, a, needs, checks)
    part = text[text.index("### Manual QA"):]
    order = ["The old session still works.", "- Before: Logging out ended", "- Now: Logging out only clears `sid`.",
             "Every user, logging out: stays logged in", "**Logging out**", "- A user", "1. Log out.",
             "- You should see: The home page.", "- It is broken if: The notes still open.", "- Log in again",
             "Also changed, worth opening once: shop/checkout.py", "- Was this intended?"]
    at = [part.index(x) for x in order]
    assert at == sorted(at) and "Run checkout with a discount" not in part


def test_manual_qa_none_says_why_in_one_line_and_disagreement_is_said(tmp_path):
    none = {"level": "none", "reasons": [], "hotspots": [], "story": {**STORY, "why": "Only comments changed."}}
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": none})
    text = run(tmp_path, a, needs, checks)
    assert "**No manual test needed.** Only comments changed." in text and "How to test it" not in text
    (tmp_path / "d").mkdir()
    a, needs, checks = setup_run(tmp_path / "d", {**load_fixture("none.json"), "manual_qa": {**none, "story": {**STORY, "why": ""}}})
    assert "**No manual test needed.** The AI reviews read the change" in run(tmp_path / "d", a, needs, checks)
    none["story"]["not_agreed"] = True
    (tmp_path / "b").mkdir()
    tmp_path = tmp_path / "b"
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": none})
    text = run(tmp_path, a, needs, checks)
    assert "**Probably no manual test needed.** One of the AI reviews" in text and "<details><summary>If you" not in text
    none["story"]["look"] = {**QA["hotspots"][0], "plan": PLAN}
    (tmp_path / "c").mkdir()
    a, needs, checks = setup_run(tmp_path / "c", {**load_fixture("none.json"), "manual_qa": none})
    text = run(tmp_path / "c", a, needs, checks)
    assert text.index("<details><summary>If you") < text.index("1. Log out.") < text.index("</details>")


def test_manual_qa_story_text_is_inert(tmp_path):
    bad = "x `a` <img src=x> [l](http://e.example) @team #1 `<script>`"
    mq = {**QA, "story": {k: bad if isinstance(v, str) else [bad] if k == "questions" else v for k, v in STORY.items()}}
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"), "manual_qa": mq})
    text = run(tmp_path, a, needs, checks)
    text = text[text.index("### Manual QA"):text.index("### Security checks")]
    assert "<img" not in text and "](http" not in text and "@team" not in text and "`<script>`" in text


def test_no_manual_qa_section_when_none_or_missing(tmp_path):
    a, needs, checks = setup_run(tmp_path, {**load_fixture("none.json"),
                                             "manual_qa": {"level": "none", "reasons": [], "hotspots": []}})
    assert "Manual QA" not in run(tmp_path, a, needs, checks)


def test_a_review_asked_by_the_dependency_check_is_in_the_title_and_said_plainly(tmp_path):
    deps = {"review_required": True, "reasons": ["pyyaml 5.3.1 (pypi): added or changed here, 2 known advisories, reachable"],
            "report": {"status": "ok", "checked": 1, "packages": []}}
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"), deps=deps)
    text = run(tmp_path, a, needs, checks)
    assert "No security risk seen: someone must approve this change before it merges" in text
    assert text.count("brings in pyyaml 5.3.1, which has 2 known vulnerabilities, and your code uses the vulnerable part") == 2
    assert "waiting for the security checks and an approval" in text


def test_quiet_checks_are_one_line_and_their_detail_is_folded(tmp_path):
    pair = {"label": "base branch now", "required": True, "error": None, "report": {"findings": [], "clean_merge": True}}
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"), merge={"review_required": False, "reasons": [], "pairs": [pair]},
                                 deps={"review_required": False, "reasons": [], "report": {"status": "ok", "checked": 3, "packages": []}})
    text = run(tmp_path, a, needs, checks)
    assert "✅ No hidden conflict with the main branch as it is now." in text and "✅ This change brings in no package" in text
    assert text.index("<details><summary>What was compared") < text.index("**With the main branch**")


def test_a_comparison_that_failed_is_never_called_clean(tmp_path):
    pair = {"label": "pr-9", "required": False, "error": "timeout", "report": None}
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"), merge={"review_required": False, "reasons": [], "pairs": [pair]},
                                 deps={"review_required": False, "reasons": [], "report": None, "error": "no network"})
    text = run(tmp_path, a, needs, checks)
    assert "No hidden conflict" not in text and "1 of 1 comparisons could not be made" in text
    assert "The dependency check did not complete: no network" in text and "brings in no package" not in text


def test_a_failed_vulnerability_lookup_is_never_a_green_tick(tmp_path):
    rep = {"status": "lookup_failed", "checked": 3, "packages": [], "notes": ["OSV did not answer"]}
    a, needs, checks = setup_run(tmp_path, load_fixture("none.json"),
                                 deps={"review_required": False, "reasons": [], "report": rep, "error": None})
    text = run(tmp_path, a, needs, checks)
    assert "did not complete: lookup failed" in text and "OSV did not answer" in text and "brings in no package" not in text


def test_unknown_wording_comes_through_unchanged():
    import plain_words as p
    assert p.problem("something new") == "something new" and p.dependency_reason("odd") == "odd" and p.area("new_area") == "new area"
    assert p.review_reasons(["the assessment requires human review"]) == ["The assessment asks for it."]
    assert p.job_reason("policy: input_handling, authentication at risk high") == \
        "The change touches handling of user input and login and sessions (high risk)"


def test_a_cut_comment_never_hides_the_notice_in_a_folded_part(tmp_path, monkeypatch):
    monkeypatch.setattr(client_comment, "MAX_CHARS", 1400)
    a, needs, checks = setup_run(tmp_path, load_fixture("high.json"), gate="success")
    text = run(tmp_path, a, needs, checks)
    assert "truncated" in text and text.count("<details>") == text.count("</details>")


def test_a_pentest_plan_replaces_the_general_ideas_and_keeps_them_folded():
    plan = {"attacker": "Any user, who picks `note_id`.", "check": "Nothing.", "tries": [
        {"do": "Send DELETE `/notes/7` as bob <img>.", "hole": "204", "safe": "403"}, {"do": "Again.", "hole": "a", "safe": "b"}]}
    mp = {"level": "required", "reasons": [], "hotspots": [{"file": "a.py", "function": "f", "lines": "3", "what_to_try": ["ids"], "plan": plan}]}
    text = "\n".join(client_comment.render_pentest(mp))
    assert "**The attacker:** Any user, who picks `note_id`." in text and "   - A hole: 204" in text and "   - Safe: 403" in text
    assert text.index("A hole") < text.index("<details>") < text.index("- Ids") and "<img>" not in text
