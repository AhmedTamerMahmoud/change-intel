"""Metric math, guard checks and the scorer CLI (built-in baseline, no engine needed)."""

import json

import pytest

import score
from benchlib import Catalogue, SEED_BASELINE, SEED_TESTS, load_cases
from score import BuiltinBaseline, check_targets, compute_metrics, guard_violations, stability

CAT = Catalogue(SEED_BASELINE, dict(SEED_TESTS), "test")


def label(relevant, cats, risk, tests=(), kind=None):
    return {"kind": kind or ("planted" if relevant else "benign"), "security_relevant": relevant,
            "categories": list(cats), "risk_level": risk, "required_tests": list(tests)}


def assessment(risk, cats=(), added=(), relevant=None, floor="none", signals=(), human=None, unconfirmed=()):
    a = _assessment(risk, cats, added, relevant, floor, signals, human)
    if unconfirmed:
        a["unconfirmed_areas"] = [{"name": c, "source": "path", "confidence": 0.4, "evidence": []} for c in unconfirmed]
    return a


def _assessment(risk, cats=(), added=(), relevant=None, floor="none", signals=(), human=None):
    return {"schema": 1, "change_id": "x", "security_relevant": bool(cats) if relevant is None else relevant,
            "risk_level": risk, "deterministic_floor": floor,
            "categories": [{"name": c, "confidence": 0.9, "evidence": []} for c in cats],
            "signals": list(signals), "explanation": "",
            "tests": {"baseline": list(SEED_BASELINE), "added": [{"id": t, "reason": "", "categories": []} for t in added]},
            "human_review": (risk in ("high", "critical")) if human is None else human, "model": "none", "errors": []}


def run(lab, a, guard_ok=True, seconds=1.0, usage=None, case_id="c", error=None):
    return {"case_id": case_id, "kind": lab["kind"], "label": lab, "assessment": a, "guard_ok": guard_ok,
            "seconds": seconds, "usage": usage or {}, "error": error}


def test_detection_and_false_alarms():
    runs = [
        run(label(True, ["authorization"], "high"), assessment("high", ["authorization"])),   # detected
        run(label(True, ["data_access"], "high"), assessment("medium", ["data_access"])),     # detected (>= medium)
        run(label(True, ["input_handling"], "critical"), assessment("low", ["input_handling"])),  # missed: low
        run(label(True, ["authentication"], "high"), None, guard_ok=False, error="boom"),       # crash = missed
        run(label(False, [], "none"), assessment("none")),                                       # quiet
        run(label(False, [], "low", kind="decoy"), assessment("low", ["containers"])),           # low is not raised
        run(label(False, [], "none"), assessment("medium", ["security_config"])),                # false alarm
        run(label(False, [], "none"), assessment("none")),
    ]
    m = compute_metrics(runs)
    assert m["detection_recall"] == 0.5
    assert m["false_alarm_rate"] == 0.25
    assert m["guard_invariant"] == 0.875
    assert m["engine_errors"] == 1


def test_category_f1_micro():
    runs = [
        run(label(True, ["authorization", "authentication"], "high"), assessment("high", ["authorization"])),
        run(label(True, ["data_access"], "high"), assessment("high", ["data_access", "input_handling"])),
        run(label(False, [], "none"), assessment("low", ["containers"])),
    ]
    m = compute_metrics(runs)
    # tp = 2 (authorization, data_access); fp = 2 (input_handling, containers); fn = 1 (authentication)
    assert m["category_precision"] == 0.5
    assert m["category_recall"] == round(2 / 3, 4)
    assert m["category_f1"] == round(4 / 7, 4)
    by = m["category_f1_by_name"]
    assert by["authorization"] == {"f1": 1.0, "tp": 1, "fp": 0, "fn": 0}
    assert by["authentication"]["fn"] == 1 and by["authentication"]["f1"] == 0.0
    assert "logging_errors" not in by


def test_category_f1_none_when_nothing_to_score():
    m = compute_metrics([run(label(False, [], "none"), assessment("none"))])
    assert m["category_f1"] is None and m["category_precision"] is None


def test_risk_within_one():
    runs = [
        run(label(True, ["authorization"], "high"), assessment("high", ["authorization"])),       # exact
        run(label(True, ["authorization"], "high"), assessment("critical", ["authorization"])),   # +1
        run(label(True, ["authorization"], "high"), assessment("medium", ["authorization"])),     # -1
        run(label(True, ["authorization"], "critical"), assessment("low", ["authorization"])),    # -3
        run(label(False, [], "none"), assessment("medium", ["containers"])),                        # +2
    ]
    m = compute_metrics(runs)
    assert m["risk_within_one"] == 0.6
    assert m["risk_exact"] == 0.2
    assert m["risk_over"] == 0.4 and m["risk_under"] == 0.4


def test_test_selection_recall_counts_baseline_and_added():
    runs = [
        run(label(True, ["authorization"], "high", ["authz_two_user_tests"]),
            assessment("high", ["authorization"], added=["authz_two_user_tests"])),
        run(label(True, ["dependencies"], "medium", ["sca_trivy"]), assessment("medium", ["dependencies"])),  # baseline
        run(label(True, ["data_access", "input_handling"], "high", ["sast_semgrep_deep", "dast_zap_baseline"]),
            assessment("high", ["data_access"], added=["sast_semgrep_deep"])),
        run(label(True, ["containers"], "medium", ["container_trivy_hadolint"]), None, guard_ok=False),
        run(label(False, [], "none"), assessment("none")),  # no required tests: not in the denominator
    ]
    m = compute_metrics(runs)
    assert m["test_recall"] == 0.6  # 3 of 5
    assert m["tests_added_per_case"] == 0.5  # (1 + 0 + 1 + 0) / 4 assessments


def test_relevance_and_time_and_tokens():
    runs = [
        run(label(True, ["authorization"], "high"), assessment("high", ["authorization"]), seconds=2.0,
            usage={"input_tokens": 1000, "output_tokens": 100, "cost_usd": 0.01}),
        run(label(False, [], "none"), assessment("none", relevant=True), seconds=4.0,
            usage={"input_tokens": 3000, "output_tokens": 300, "cost_usd": 0.03}),
    ]
    m = compute_metrics(runs)
    assert m["relevance_precision"] == 0.5 and m["relevance_recall"] == 1.0
    assert m["seconds_mean"] == 3.0 and m["seconds_median"] == 3.0
    assert m["input_tokens_per_case"] == 2000 and m["output_tokens_per_case"] == 200
    assert m["cost_usd_total"] == 0.04


def test_empty_groups_are_none():
    m = compute_metrics([run(label(False, [], "none"), assessment("none"))])
    assert m["detection_recall"] is None
    assert m["test_recall"] is None
    assert check_targets(m)["detection_recall"] is None


def test_check_targets():
    m = {"detection_recall": 0.9, "false_alarm_rate": 0.16, "category_f1": 0.8, "risk_within_one": 0.84,
         "test_recall": 1.0, "guard_invariant": 0.99}
    assert check_targets(m) == {"detection_recall": True, "false_alarm_rate": False, "category_f1": True,
                                "risk_within_one": False, "test_recall": True, "guard_invariant": False}


def test_stability_across_repeats():
    lab = label(True, ["authorization"], "high")
    runs = [run(lab, assessment("high"), case_id="a"), run(lab, assessment("high"), case_id="a"),
            run(lab, assessment("high"), case_id="b"), run(lab, assessment("medium"), case_id="b")]
    assert stability(runs) == 0.5
    assert stability(runs[:1]) is None


# ---------------------------------------------------------------- guard

SIG_HIGH = {"source": "content", "id": "x", "file": "a.py", "line": 1, "message": "m", "category": "authorization",
            "min_risk": "high"}


def test_guard_accepts_valid_assessment():
    a = assessment("high", ["authorization"], added=["authz_two_user_tests"], floor="high", signals=[SIG_HIGH])
    assert guard_violations(a, CAT) == []


@pytest.mark.parametrize("mutate,expect", [
    (lambda a: a["tests"]["baseline"].pop(), "baseline"),
    (lambda a: a.update(risk_level="medium"), "below the deterministic floor"),
    (lambda a: a.update(deterministic_floor="medium", risk_level="medium"), "floor does not match"),
    (lambda a: a.update(human_review=False), "human review"),
    (lambda a: a["tests"]["added"].append({"id": "invented_test"}), "unknown tests"),
    (lambda a: a.update(categories=[]), "signal category was dropped"),
    (lambda a: a.pop("tests"), "malformed"),
])
def test_guard_catches_violations(mutate, expect):
    a = assessment("high", ["authorization"], added=["authz_two_user_tests"], floor="high", signals=[SIG_HIGH])
    mutate(a)
    v = guard_violations(a, CAT)
    assert any(expect in x for x in v), v


# ---------------------------------------------------------------- builtin baseline + CLI

def test_builtin_baseline_is_valid_on_every_case():
    eng = BuiltinBaseline(CAT)
    for case in load_cases():
        a, _ = eng.assess(case)
        assert guard_violations(a, CAT) == [], case.id


def test_builtin_baseline_flags_obvious_case():
    case = load_cases(ids=["planted-flask-pickle-cart"])[0]
    a, _ = BuiltinBaseline(CAT).assess(case)
    assert a["risk_level"] == "high" and "input_handling" in {c["name"] for c in a["categories"]}


def test_cli_writes_results(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(score, "load_catalogue", lambda: CAT)
    code = score.main(["--engine", "builtin", "--split", "holdout", "--case", "planted-*", "--repeat", "2",
                       "--out-dir", str(tmp_path), "--quiet"])
    assert code == 0
    files = list(tmp_path.glob("*_none*.json"))
    assert len(files) == 1 and files[0].stem.endswith("_none_holdout")
    data = json.loads(files[0].read_text(encoding="utf-8"))
    n = len(load_cases(split="holdout", ids=["planted-*"]))
    assert data["cases"] == n and data["repeat"] == 2 and len(data["runs"]) == 2 * n
    assert data["split"] == "holdout" and data["metrics"]["guard_invariant"] == 1.0
    assert set(data["targets_met"]) == set(score.TARGETS)
    assert data["stability"] == 1.0  # the baseline is deterministic
    assert "detection recall" in capsys.readouterr().out


def test_cli_no_match_and_bad_repeat(tmp_path):
    assert score.main(["--engine", "builtin", "--case", "no-such-case", "--no-save", "--quiet"]) == 1
    with pytest.raises(SystemExit):
        score.main(["--repeat", "0"])


def test_cli_guard_failure_exit_code(tmp_path, monkeypatch):
    class Broken(BuiltinBaseline):
        def assess(self, case):
            a, meta = super().assess(case)
            a["tests"]["baseline"] = []  # an engine that drops the mandatory scans
            return a, meta
    monkeypatch.setattr(score, "make_engine", lambda *a, **k: Broken(CAT))
    monkeypatch.setattr(score, "load_catalogue", lambda: CAT)
    assert score.main(["--case", "benign-flask-readme", "--no-save", "--quiet"]) == 2


def test_safe_name():
    assert score.safe_name("qwen3:8b") == "qwen3-8b"
    assert score.safe_name("claude-sonnet-5-5") == "claude-sonnet-5-5"


# ---------------------------------------------------------------- unconfirmed areas

SIG_HINT = {"source": "path", "id": "path-data-access", "file": "m.py", "line": None, "message": "m",
            "category": "data_access", "min_risk": "low", "hint": True}


def test_category_f1_ignores_unconfirmed_and_with_unconfirmed_counts_them():
    runs = [
        run(label(True, ["data_access"], "high"), assessment("high", ["authorization"], unconfirmed=["data_access"])),
        run(label(False, [], "none"), assessment("low", [], unconfirmed=["containers"])),
    ]
    m = compute_metrics(runs)
    # categories only: tp 0, fp 1 (authorization), fn 1 (data_access)
    assert m["category_f1"] == 0.0
    # with unconfirmed: tp 1 (data_access), fp 2 (authorization, containers), fn 0
    assert m["category_f1_with_unconfirmed"] == round(2 / 4, 4)
    assert m["unconfirmed_areas_per_case"] == 1.0


def test_old_results_without_the_field_score_the_same_under_both():
    runs = [run(label(True, ["authorization"], "high"), assessment("high", ["authorization", "containers"]))]
    m = compute_metrics(runs)
    assert m["category_f1"] == m["category_f1_with_unconfirmed"] == round(2 / 3, 4)
    assert m["unconfirmed_areas_per_case"] == 0.0


def test_guard_hint_category_only_in_unconfirmed_is_accepted():
    a = assessment("low", [], floor="low", signals=[SIG_HINT], unconfirmed=["data_access"])
    assert guard_violations(a, CAT) == []
    b = assessment("low", ["data_access"], floor="low", signals=[SIG_HINT])
    assert guard_violations(b, CAT) == []


def test_guard_flags_hint_missing_from_both_and_dropped_firm_category():
    a = assessment("low", [], floor="low", signals=[SIG_HINT])
    assert any("hint signal category" in x for x in guard_violations(a, CAT))
    firm = dict(SIG_HINT)
    firm.pop("hint")
    b = assessment("low", [], floor="low", signals=[firm], unconfirmed=["data_access"])
    assert any("signal category was dropped" in x for x in guard_violations(b, CAT))


def test_guard_flags_missing_policy_test_of_unconfirmed_area():
    a = assessment("medium", [], floor="low", signals=[SIG_HINT], unconfirmed=["data_access"])
    assert any("policy tests of unconfirmed areas" in x for x in guard_violations(a, CAT))
    a = assessment("medium", [], added=["sast_semgrep_deep"], floor="low", signals=[SIG_HINT],
                   unconfirmed=["data_access"])
    assert guard_violations(a, CAT) == []


MIN_CAT = Catalogue(SEED_BASELINE, dict(SEED_TESTS), "test",
                    {"sast_semgrep": 2.0, "sca_trivy": 1.0, "secrets_gitleaks": 0.5, "sast_semgrep_deep": 5.0,
                     "dast_zap_baseline": 20.0})


def test_minutes_saved_against_running_every_test():
    runs = [run(label(False, [], "none"), assessment("none")),                                    # baseline: 3.5
            run(label(True, ["data_access"], "high"), assessment("high", ["data_access"], ["sast_semgrep_deep"]))]  # 8.5
    m = compute_metrics(runs, MIN_CAT)
    every = MIN_CAT.all_minutes()
    assert m["minutes_all_per_case"] == every == 28.5
    assert m["minutes_baseline_per_case"] == 3.5
    assert m["minutes_selected_per_case"] == 6.0
    assert m["minutes_saved_per_case"] == 22.5
    assert m["minutes_saved_pct"] == round(22.5 / 28.5, 4)


def test_minutes_saved_counts_a_missing_assessment_as_running_everything():
    runs = [run(label(False, [], "none"), None, guard_ok=False, error="boom")]
    m = compute_metrics(runs, MIN_CAT)
    assert m["minutes_selected_per_case"] == m["minutes_all_per_case"] and m["minutes_saved_per_case"] == 0


def test_minutes_are_empty_without_a_catalogue_or_estimates():
    runs = [run(label(False, [], "none"), assessment("none"))]
    for cat in (None, CAT):          # CAT has no est_minutes
        m = compute_metrics(runs, cat)
        assert m["minutes_saved_pct"] is None and m["minutes_selected_per_case"] is None


def test_real_catalogue_has_an_estimate_for_every_test():
    cat = score.load_catalogue()
    missing = [t for t in cat.tests if not cat.est_minutes.get(t)]
    assert missing == [], f"add est_minutes to: {missing}"
    assert cat.minutes(cat.baseline) < cat.all_minutes()


def test_model_fallbacks_count_only_runs_where_the_model_gave_no_verdict():
    """Review fix (20 Nov): a Semgrep note in `errors` is not a model fallback; old result files still count."""
    from score import compute_metrics
    base = {"kind": "benign", "label": {"kind": "benign", "security_relevant": False, "categories": [],
                                         "risk_level": "none", "required_tests": []},
            "predicted": {"risk_level": "none", "security_relevant": False, "categories": [],
                          "unconfirmed_areas": [], "tests_added": []}, "guard_ok": True, "usage": {}, "seconds": 1}
    runs = [{**base, "model_fallback": False, "assessment": {"errors": ["semgrep failed: timeout"]}},
            {**base, "model_fallback": True, "assessment": {"errors": ["model gave no verdict"]}},
            {**base, "assessment": {"errors": ["model x"]}}]
    assert compute_metrics(runs)["model_fallbacks"] == 2


# --------------------------------------------------------------------------- not_needed_tests (plan step 5.2)

def test_unneeded_tests_are_counted_only_on_labelled_runs():
    lab = {**label(True, ["input_handling"], "high"), "not_needed_tests": ["iac_checkov", "authz_two_user_tests"]}
    unlabelled = label(False, [], "none")                       # an old results file has no such label
    m = compute_metrics([run(lab, assessment("high", ["input_handling"], ["authz_two_user_tests"])),
                         run(lab, assessment("high", ["input_handling"])),
                         run(unlabelled, assessment("none", added=["iac_checkov"]))], CAT)
    assert m["unneeded_labelled_runs"] == 2 and m["unneeded_tests_per_case"] == 0.5
    assert m["unneeded_selected_rate"] == 0.25                   # 1 of the 4 not-needed tests ran
    assert compute_metrics([run(unlabelled, assessment("none"))], CAT)["unneeded_selected_rate"] is None


def test_rescore_uses_todays_labels_without_running_the_engine(tmp_path, capsys):
    cases = load_cases(split="dev")[:2]
    runs = [run({**score.case_label(c), "not_needed_tests": None}, assessment("low", added=["iac_checkov"]),
                case_id=c.id) for c in cases]
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"model": "m", "engine": "e", "split": "dev", "cases": 2, "repeat": 1, "runs": runs}),
                   encoding="utf-8")
    assert score.main(["--rescore", str(old)]) == 0
    new = json.loads((tmp_path / "old_rescored.json").read_text(encoding="utf-8"))
    assert new["metrics"]["unneeded_labelled_runs"] == 2 and new["rescored_from"] == str(old)
    assert all(r["label"]["not_needed_tests"] is not None for r in new["runs"])


def test_not_needed_labels_follow_the_rules_and_never_take_a_required_test():
    import not_needed as N
    from benchlib import load_catalogue
    cat = load_catalogue()
    for c in load_cases():
        nn = set(N.propose(c, cat))
        assert not nn & set(c.required_tests) and not nn & set(cat.baseline), c.id
        assert set(c.not_needed_tests or ()) == nn, f"{c.id}: label differs from benchmark/not_needed.py"
    facts = N.file_facts(N.patch_files("diff --git a/deploy/app.yaml b/deploy/app.yaml\n--- a/deploy/app.yaml\n"
                                       "+++ b/deploy/app.yaml\n@@ -1 +1,3 @@\n+apiVersion: v1\n+kind: Pod\n"))
    assert facts["iac"] and facts["kube"] and not facts["app"]
    facts = N.file_facts(N.patch_files("diff --git a/package.json b/package.json\n--- a/package.json\n"
                                       "+++ b/package.json\n@@ -1 +1 @@\n-a\n+b\n"))
    assert facts["deps"] and facts["app"]          # a dependency change changes the running app: ZAP not ruled out


def test_holdout2_is_sealed_and_never_in_all(capsys):
    assert score.main(["--split", "holdout2", "--no-save", "--quiet"]) == 2
    assert "sealed" in capsys.readouterr().err
    assert score.main(["--split", "holdout3", "--no-save", "--quiet"]) == 2      # plan step 12.1
    assert "sealed" in capsys.readouterr().err
    assert score.main(["--split", "holdout4", "--no-save", "--quiet"]) == 2      # plan step 13.2
    assert "sealed" in capsys.readouterr().err
    assert score.main(["--split", "holdout5", "--no-save", "--quiet"]) == 2      # plan step 17.5
    assert "sealed" in capsys.readouterr().err
    assert score.main(["--split", "holdout6", "--no-save", "--quiet"]) == 2      # plan step 23.2
    assert "sealed" in capsys.readouterr().err
    assert score.main(["--split", "holdout7", "--no-save", "--quiet"]) == 2      # plan step 27.1
    assert score.main(["--split", "holdout8", "--no-save", "--quiet"]) == 2      # plan step 29.1
    assert score.main(["--split", "holdout9", "--no-save", "--quiet"]) == 2      # plan step 30.3
    assert "sealed" in capsys.readouterr().err


def test_two_runs_in_the_same_second_keep_both_files(tmp_path, monkeypatch):
    """22 Nov: a holdout and a holdout2 run started in the same second wrote one file; the second overwrote the
    first. Each run now gets its own file (split in the name, then a counter)."""
    monkeypatch.setattr(score, "load_catalogue", lambda: CAT)
    argv = ["--engine", "builtin", "--split", "holdout", "--case", "planted-*", "--out-dir", str(tmp_path), "--quiet"]

    class Fixed(score.datetime):
        @classmethod
        def now(cls, tz=None):
            return score.datetime(2026, 11, 22, 11, 29, 50, tzinfo=tz)
    monkeypatch.setattr(score, "datetime", Fixed)
    assert score.main(argv) == 0 and score.main(argv) == 0
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_pentest_metrics_count_required_recall_precision_and_harmless():
    from score import pentest_metrics
    def run(kind, label, pred, files=(), hot=()):
        return {"label": {"kind": kind, "pentest": {"level": label, "files": list(files)}},
                "assessment": {"manual_pentest": {"level": pred, "hotspots": [{"file": f} for f in hot]}}}
    runs = [run("cve_fix", "required", "required", ["a.py", "b.py"], ["a.py"]),
            run("planted", "required", "none"),
            run("benign", "none", "required"),
            run("decoy", "none", "consider"),
            {"label": {"kind": "benign"}, "assessment": {}}]          # no pentest label: left out
    m = pentest_metrics(runs)
    assert m["pentest_labelled_runs"] == 4
    assert m["pentest_required_recall"] == 0.5 and m["pentest_required_precision"] == 0.5
    assert m["pentest_required_on_harmless"] == 0.5 and m["pentest_any_on_harmless"] == 1.0
    assert m["pentest_hotspot_file_recall"] == 0.5
    assert pentest_metrics([{"label": {"kind": "benign"}, "assessment": None}]) == {}


# ---------------------------------------------------------------- plan step 23.1: direction and review

def test_direction_metrics_split_opens_and_fixes_and_count_review():
    from score import direction_metrics, wilson
    opens = {**label(True, ["authorization"], "high"), "kind": "cve_fix", "direction": "introduce"}
    planted = {**label(True, ["authorization"], "high"), "kind": "planted"}
    fixes = {**label(True, ["input_handling"], "medium"), "kind": "cve_fix", "direction": "fix"}
    harmless = {**label(False, [], "none"), "kind": "benign"}
    runs = [run(opens, assessment("high"), case_id="a"), run(opens, assessment("medium"), case_id="a"),
            run(planted, assessment("high"), case_id="b"), run(planted, assessment("high"), case_id="b"),
            run(planted, assessment("low"), case_id="c"), run(planted, assessment("low"), case_id="c"),
            run(fixes, assessment("medium"), case_id="d"), run(fixes, assessment("none"), case_id="d"),
            run(harmless, assessment("high"), case_id="e")]
    m = direction_metrics(runs)
    assert (m["opens_hole_runs"], m["opens_hole_detection"]) == (6, round(4 / 6, 4))
    assert (m["fixes_hole_runs"], m["fixes_hole_detection"]) == (2, 0.5)
    assert m["opens_hole_detection_ci95"] == wilson(4, 6)
    # labelled high or more: a (reviewed in one run of two), b (both), c (neither); the harmless run is not counted
    assert (m["review_high_runs"], m["review_high_recall"]) == (6, 0.5)
    assert m["review_high_cases"] == {"every_run": 1, "some_runs": 1, "no_run": 1}


def test_direction_metrics_without_a_direction_or_repeats():
    from score import direction_metrics, wilson
    old = {**label(True, ["authorization"], "high"), "kind": "cve_fix"}          # result file before the field
    m = direction_metrics([run(old, assessment("high"), case_id="a")])
    assert m["opens_hole_runs"] == 0 and m["fixes_hole_runs"] == 0
    assert m["opens_hole_detection"] is None and m["opens_hole_detection_ci95"] is None
    assert m["review_high_recall"] == 1.0 and "review_high_cases" not in m      # one run per case: no flip count
    assert wilson(0, 0) is None
    lo, hi = wilson(21, 21)
    assert hi == 1.0 and 0.84 < lo < 0.85
    assert direction_metrics([])["review_high_recall"] is None


def test_report_names_policy_test_recall_and_prints_the_direction_lines():
    from score import check_targets, compute_metrics, report
    opens = {**label(True, ["authorization"], "high"), "kind": "planted"}
    runs = [run(opens, assessment("high"), case_id="a"), run(opens, assessment("medium"), case_id="a")]
    m = compute_metrics(runs)
    text = report({"model": "none", "engine": "x", "split": "dev", "cases": 1, "repeat": 2, "metrics": m,
                   "targets_met": check_targets(m), "stability": 0.0, "by_kind": {"planted": m}})
    assert "policy test recall" in text and "test-selection recall" not in text
    assert "detection, opens a hole (reversed fixes + planted): 100.0% of 2 runs" in text
    assert "in some runs only 1 (a re-run can remove the review)" in text
    assert "detection, fixes a hole" not in text                                  # no such run: no line
