"""ci/run_merge.py: review rule, fail-closed on the base pair, notes for other PRs, inert untrusted text."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import run_merge

FAKE_ENGINE = r'''
import json, sys
args = sys.argv[1:]
a = args[args.index("--a") + 1]
out = args[args.index("--out") + 1]
plan = json.loads({plan!r})
what = plan.get(a, "clean")
if what == "crash":
    print("Traceback: boom", file=sys.stderr); sys.exit(1)
if what == "garbage":
    open(out, "w").write("{{nope"); sys.exit(0)
findings = []
if what in ("medium", "high", "low"):
    findings = [{{"kind": "signature_mismatch", "severity": what, "title": "call to get_note(id) <img src=x> @team",
                 "evidence": [{{"file": "app/share.py", "line": 4}}]}}]
r = {{"clean_merge": what != "conflict", "conflicts": ["a.py"] if what == "conflict" else [], "findings": findings,
      "verdict": "block" if what == "high" else ("review" if findings or what == "conflict" else "ok"),
      "risk_level": what if findings else "none"}}
json.dump(r, open(out, "w"))
'''


def engine(tmp_path: Path, plan: dict) -> str:
    script = tmp_path / "engine.py"
    script.write_text(FAKE_ENGINE.format(plan=json.dumps(plan)), encoding="utf-8")
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"


def run(tmp_path, plan, *others):
    gh = tmp_path / "gh_output"
    rc = run_merge.main(["--repo", str(tmp_path), "--head", "h" * 40, "--base-tip", "base", "--out-dir",
                         str(tmp_path / "merge"), "--engine-cmd", engine(tmp_path, plan), "--github-output", str(gh),
                         *[x for o in others for x in ("--other", o)]])
    report = json.loads((tmp_path / "merge" / "merge.json").read_text(encoding="utf-8"))
    section = (tmp_path / "merge" / "section.md").read_text(encoding="utf-8")
    return rc, report, section, gh.read_text()


def test_clean_merge_needs_no_review(tmp_path):
    rc, r, section, gh = run(tmp_path, {}, "pr-12=refs/remotes/pr/12")
    assert rc == 0 and r["review_required"] is False and gh.strip() == "review_required=false"
    assert [p["label"] for p in r["pairs"]] == ["base branch now", "pr-12"]
    assert "no hidden conflict found" in section


def test_medium_finding_requires_review_low_does_not(tmp_path):
    (tmp_path / "m").mkdir()
    (tmp_path / "l").mkdir()
    _, r, _, gh = run(tmp_path / "m", {"base": "medium"})
    assert r["review_required"] is True and "review_required=true" in gh
    assert "signature_mismatch" in r["reasons"][0]
    _, r, _, _ = run(tmp_path / "l", {"base": "low"})
    assert r["review_required"] is False


def test_engine_failure_on_the_base_pair_fails_closed(tmp_path):
    for i, mode in enumerate(("crash", "garbage")):
        d = tmp_path / str(i)
        d.mkdir()
        rc, r, section, _ = run(d, {"base": mode})
        assert rc == 0 and r["review_required"] is True and "did not complete" in r["reasons"][0]
        assert "not checked" in section


def test_failure_on_another_pr_is_only_a_note(tmp_path):
    rc, r, section, _ = run(tmp_path, {"refs/remotes/pr/7": "crash"}, "pr-7=refs/remotes/pr/7")
    assert r["review_required"] is False and "note only" in section


def test_finding_against_another_open_pr_requires_review(tmp_path):
    _, r, _, _ = run(tmp_path, {"refs/remotes/pr/7": "high"}, "pr-7=refs/remotes/pr/7")
    assert r["review_required"] is True and r["reasons"][0].startswith("pr-7: [high]")


def test_textual_conflict_is_listed_not_a_reason(tmp_path):
    _, r, section, _ = run(tmp_path, {"refs/remotes/pr/9": "conflict"}, "pr-9=refs/remotes/pr/9")
    assert r["review_required"] is False and "both change the same lines" in section


def test_bad_other_labels_are_ignored(tmp_path, capsys):
    _, r, _, _ = run(tmp_path, {}, "pr 1; rm -rf=x", "=refs/x", "ok-label=refs/remotes/pr/3")
    assert [p["label"] for p in r["pairs"]] == ["base branch now", "ok-label"]
    assert "ignoring bad --other" in capsys.readouterr().err


def test_untrusted_text_is_inert_in_the_section(tmp_path):
    _, _, section, _ = run(tmp_path, {"base": "high"})
    assert "<img" not in section and "@team" not in section and "&lt;img" in section


def test_findings_name_the_sides_and_leave_code_alone():
    import plain_words as p
    assert p.merge_reason("pr-7: [high] control_gap: New route `A` on B lacks `@on A`, which A added to the existing routes") == \
        "With pull request 7, high risk, missing protection: New route `A` on this pull request lacks `@on A`, " \
        "which pull request 7 added to the existing routes"
    assert p.merge_reason("the merge check did not complete") == "the merge check did not complete"
