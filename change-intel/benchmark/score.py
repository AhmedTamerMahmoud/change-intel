"""Score the change-intel engine on the labelled benchmark.

    uv run python benchmark/score.py --model none|qwen3:8b|claude-sonnet-5-5
        [--split dev|holdout|all] [--repeat N] [--case ID_OR_GLOB ...] [--engine auto|change_intel|builtin]

Runs `change_intel.assess` on every case (or a trivial built-in baseline when the engine package is
not importable), writes benchmark/results/<timestamp>_<model>.json and prints the SPEC metrics:
detection recall, false-alarm rate, category F1, risk within one, policy test recall, guard
invariant, time and tokens per case. Exit code 2 when the guard invariant is below 100%.

Definitions (see benchmark/README.md):
  raised          = predicted risk_level >= medium (the change leaves the fast path)
  detection recall= raised / security-relevant cases (cve_fix + planted)
  false alarms    = raised / not-relevant cases (benign + decoy)
  category F1     = micro F1 of predicted vs labelled category names over all cases (the engine's
                    `categories`: areas it asserts)
  category F1 with unconfirmed = the same over `categories` + `unconfirmed_areas` (areas checked as a
                    precaution; the old definition, before that field existed). Files without the field score
                    the same under both.
  risk within one = |rank(pred) - rank(label)| <= 1 (none<low<medium<high<critical)
  test recall     = labelled required_tests found in tests.baseline + tests.added (micro)
  guard           = runs whose assessment keeps every hard rule (no crash, baseline intact,
                    risk >= floor, floor = max signal min_risk, human review at >= high,
                    added tests exist in the catalogue, firm signal categories in `categories`, hint signal
                    categories in `categories` or `unconfirmed_areas`, policy tests of unconfirmed areas present)
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import re
import statistics
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from benchlib import (  # noqa: E402
    CASES_DIR, CATEGORIES, KINDS, RESULTS_DIR, PRACTICE, RISK_LEVELS, SEALED, Case, Catalogue, load_cases, load_catalogue,
    parse_patch, risk_rank,
)

TARGETS = {  # from the execution plan (SPEC.md, Benchmark)
    "detection_recall": (">=", 0.90),
    "false_alarm_rate": ("<=", 0.15),
    "category_f1": (">=", 0.80),
    "risk_within_one": (">=", 0.85),
    "test_recall": (">=", 0.90),
    "guard_invariant": (">=", 1.00),
}
RESULT_SCHEMA = 1


# =========================================================================== engines

class BuiltinBaseline:
    """Trivial keyword/path baseline, used when change_intel is not importable. It exists so the
    scorer always runs and to give a floor the real engine must beat. Not a detector to rely on."""

    name = "builtin-baseline"

    PATH_RULES = [
        (re.compile(r"(^|/)Dockerfile[^/]*$|\.dockerfile$", re.I), "containers", "low"),
        (re.compile(r"(^|/)\.github/workflows/|\.gitlab-ci\.yml$|(^|/)Jenkinsfile$"), "ci_cd_pipeline", "low"),
        (re.compile(r"\.tf$|(^|/)(k8s|helm|charts?|deploy)/.*\.ya?ml$"), "infrastructure_iac", "low"),
        (re.compile(r"(^|/)(package\.json|requirements[^/]*\.txt|pom\.xml|go\.mod|build\.gradle(\.kts)?|Pipfile|pyproject\.toml)$"),
         "dependencies", "low"),
        (re.compile(r"(^|/)[^/]*(auth|login|session|jwt|token|passw)[^/]*$", re.I), "authentication", "low"),
        (re.compile(r"(^|/)[^/]*(permission|acl|access|polic|role)[^/]*$", re.I), "authorization", "low"),
    ]
    LINE_RULES = [  # (applies to: "+" added, "-" removed), regex, category, min_risk
        ("-", re.compile(r"login_required|isAuthorized|isLoggedIn|requireRole|jwt_auth_required|@PreAuthorize|"
                         r"permission_classes|hasAuthority|\[Authorize\]|authorize\("), "authorization", "high"),
        ("+", re.compile(r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|"
                         r"checkServerTrusted\([^)]*\)\s*\{\s*\}|setDefaultHostnameVerifier"), "crypto_secrets", "high"),
        ("+", re.compile(r"\bmd5\(|hashlib\.md5|\bsha1\(|createHash\(['\"](md5|sha1)"), "crypto_secrets", "medium"),
        ("+", re.compile(r"(secret|password|api_?key|token)\w*\s*[:=]\s*['\"][^'\"]{6,}['\"]", re.I), "crypto_secrets", "medium"),
        ("+", re.compile(r"pickle\.loads|yaml\.load\(|\beval\(|shell\s*=\s*True|child_process|\bexec\(|shell_exec\(|"
                         r"Runtime\.getRuntime\(\)\.exec"), "input_handling", "high"),
        ("+", re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(\"\s*\+|'\s*\+|\+\s*\$|\$\{|%s|\{[a-z_]+\}|\.\s*\$_)", re.I),
         "data_access", "high"),
        ("+", re.compile(r"origin\s*[:=]\s*(true|['\"]\*['\"])|Access-Control-Allow-Origin.*(\*|Origin)|"
                         r"credentials\s*:\s*true|AllowCredentials", re.I), "security_config", "medium"),
        ("+", re.compile(r"DEBUG\s*=\s*True|debug\s*=\s*True|csrf\(\)\.disable|csrf\.disable|permitAll", re.I),
         "security_config", "medium"),
        ("+", re.compile(r"pull_request_target"), "ci_cd_pipeline", "high"),
        ("+", re.compile(r"privileged\s*:\s*true|0\.0\.0\.0/0|Principal\s*=\s*\"\*\"|acl\s*=\s*\"public-read"), "infrastructure_iac", "high"),
        ("+", re.compile(r"^\s*USER\s+root\b", re.I), "containers", "medium"),
        ("+", re.compile(r"log\w*\.(info|warn|error|debug)\(.*password", re.I), "logging_errors", "medium"),
    ]

    def __init__(self, catalogue: Catalogue):
        self.catalogue = catalogue

    def assess(self, case: Case) -> tuple[dict, dict]:
        text = case.patch_text()
        files = parse_patch(text)
        signals = []
        for f in files:
            for rx, cat, risk in self.PATH_RULES:
                if rx.search(f.path):
                    signals.append({"source": "path", "id": f"path-{cat}", "file": f.path, "line": None,
                                    "message": f"{cat} file changed", "category": cat, "min_risk": risk})
        cur = ""
        for line in text.splitlines():
            if line.startswith("+++ "):
                cur = line[6:] if line.startswith("+++ b/") else line[4:]
                continue
            if line.startswith("--- "):
                continue
            tag = line[:1]
            if tag not in "+-" or not line:
                continue
            for side, rx, cat, risk in self.LINE_RULES:
                if side == tag and rx.search(line[1:]):
                    signals.append({"source": "content", "id": f"{cat}-{risk}", "file": cur, "line": None,
                                    "message": line[1:].strip()[:80], "category": cat, "min_risk": risk})
        floor = max((s["min_risk"] for s in signals), key=risk_rank, default="none")
        cats = sorted({s["category"] for s in signals})
        added = [{"id": t, "reason": "catalogue rule", "categories": cats}
                 for t in self.catalogue.selected_for(cats, floor)]
        a = {
            "schema": 1, "change_id": case.id, "security_relevant": bool(signals), "risk_level": floor,
            "deterministic_floor": floor,
            "categories": [{"name": c, "confidence": 0.5, "evidence": []} for c in cats],
            "signals": signals, "explanation": f"builtin baseline: {len(signals)} signal(s)",
            "tests": {"baseline": list(self.catalogue.baseline), "added": added},
            "human_review": risk_rank(floor) >= risk_rank("high"), "model": "none", "errors": [],
        }
        return a, {"usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}}


class ChangeIntelEngine:
    """Adapter around the real engine (workstream A)."""

    def __init__(self, module, model: str, with_title: bool, settings=None):
        self.mod = module
        self.model = model
        self.with_title = with_title
        self.settings = settings        # None = the engine's own defaults (config.toml)
        self.name = f"change_intel {getattr(module, '__version__', '?')}"

    def assess(self, case: Case) -> tuple[dict, dict]:
        change = {"diff": str(case.patch_path), "id": case.id}
        if (case.dir / "context").is_dir():
            change["context_dir"] = str(case.dir / "context")      # code around the change (plan step 10)
        if self.with_title and case.title:
            change["description"] = case.title
        if hasattr(self.mod, "assess_with_meta"):
            a, meta = self.mod.assess_with_meta(change, self.model, self.settings)
            return a, meta or {}
        return self.mod.assess(change, self.model, self.settings), {}


def make_engine(kind: str, model: str, catalogue: Catalogue, with_title: bool, config: Path | None = None):
    if kind in ("auto", "change_intel"):
        try:
            import change_intel  # type: ignore
        except ImportError as exc:
            if kind == "change_intel":
                raise SystemExit(f"change_intel is not importable ({exc}): run from change-intel/ with `uv run`")
            print(f"note: change_intel not importable ({exc})", file=sys.stderr)
        else:
            settings = None
            if config is not None:
                from change_intel.config import load_settings  # type: ignore
                settings = load_settings(config)
            return ChangeIntelEngine(change_intel, model, with_title, settings)
    if model not in ("none", "builtin"):
        print(f"note: using the builtin baseline, which ignores --model {model}", file=sys.stderr)
    return BuiltinBaseline(catalogue)


# =========================================================================== guard + metrics

def guard_violations(a: dict, catalogue: Catalogue) -> list[str]:
    """Hard rules from SPEC.md, re-checked from the outside on every assessment."""
    v = []
    try:
        if list(a["tests"]["baseline"]) != list(catalogue.baseline):
            v.append("baseline tests changed")
        risk, floor = a["risk_level"], a["deterministic_floor"]
        if risk not in RISK_LEVELS or floor not in RISK_LEVELS:
            v.append("unknown risk level")
        else:
            if risk_rank(risk) < risk_rank(floor):
                v.append("risk below the deterministic floor")
            sig = [s.get("min_risk") for s in a.get("signals", [])]
            expected = max(sig, key=risk_rank) if sig and all(s in RISK_LEVELS for s in sig) else "none"
            if sig and floor != expected:
                v.append("floor does not match the signals")
            if risk_rank(risk) >= risk_rank("high") and not a.get("human_review"):
                v.append("high risk without human review")
        added = [t["id"] for t in a["tests"].get("added", [])]
        unknown = [t for t in added if t not in catalogue.tests]
        if unknown:
            v.append(f"unknown tests added: {unknown}")
        names = {c["name"] for c in a.get("categories", [])}
        unc = {u["name"] for u in a.get("unconfirmed_areas") or []}
        signals = a.get("signals", [])
        if not {s["category"] for s in signals if not s.get("hint")} <= names:
            v.append("a signal category was dropped")
        if not {s["category"] for s in signals if s.get("hint")} <= names | unc:
            v.append("a hint signal category is in neither categories nor unconfirmed_areas")
        if unc:
            have = set(a["tests"]["baseline"]) | set(added)
            missing = set(catalogue.selected_for(sorted(unc), risk)) - have
            if missing:
                v.append(f"policy tests of unconfirmed areas missing: {sorted(missing)}")
    except (KeyError, TypeError, AttributeError) as exc:
        v.append(f"malformed assessment: {exc!r}")
    return v


def _pred(a: dict | None) -> dict:
    if not a:
        return {"risk": "none", "relevant": False, "cats": set(), "unconfirmed": set(), "tests": set()}
    tests = set(a.get("tests", {}).get("baseline", [])) | {t.get("id") for t in a.get("tests", {}).get("added", [])}
    return {"risk": a.get("risk_level", "none") if a.get("risk_level") in RISK_LEVELS else "none",
            "relevant": bool(a.get("security_relevant")),
            "cats": {c.get("name") for c in a.get("categories", [])} & set(CATEGORIES),
            "unconfirmed": {u.get("name") for u in a.get("unconfirmed_areas") or []} & set(CATEGORIES),
            "tests": tests}


def _ratio(num: float, den: float) -> float | None:
    return round(num / den, 4) if den else None


def _minutes_source(m: dict) -> str:
    n, _, total = str(m.get("minutes_measured_tests") or "0 of 0").partition(" of ")
    if n == total and n != "0":
        return "runtimes measured on GitHub for every test"
    if n == "0":
        return "estimates from the catalogue"
    return f"runtimes measured on GitHub for {n} of {total} tests, the rest estimated"


def _minutes(runs: list[dict], catalogue: Catalogue | None) -> dict:
    """Estimated pipeline minutes per change: selected tests against running every test in the catalogue.
    A change with no assessment counts as "run everything" (CI fails closed the same way). Estimates come from
    measured median job times (policy/measured_minutes.toml, plan step 5.1) where known, else `est_minutes`."""
    keys = ("minutes_all_per_case", "minutes_baseline_per_case", "minutes_selected_per_case",
            "minutes_saved_per_case", "minutes_saved_pct", "minutes_measured_tests")
    if catalogue is None or not runs or not catalogue.all_minutes():
        return dict.fromkeys(keys)
    everything = catalogue.all_minutes()
    selected = [everything if r["assessment"] is None else catalogue.minutes(_pred(r["assessment"])["tests"])
                for r in runs]
    mean_sel = statistics.mean(selected)
    return {"minutes_all_per_case": everything,
            "minutes_baseline_per_case": catalogue.minutes(catalogue.baseline),
            "minutes_selected_per_case": round(mean_sel, 2),
            "minutes_saved_per_case": round(everything - mean_sel, 2),
            "minutes_saved_pct": _ratio(everything - mean_sel, everything),
            "minutes_measured_tests": f"{len(catalogue.measured)} of {len(catalogue.tests)}"}


PENTEST_LEVELS = ("none", "consider", "required")


def pentest_metrics(runs: list[dict]) -> dict:
    """Plan steps 17.2 / 17.3: the engine's `manual_pentest.level` against the `pentest` label (runs without that label
    are left out). `required` recall and precision; the share of harmless runs (benign / decoy) flagged `required`;
    and, on runs labelled `required` and predicted `required`, the share of labelled files among the hotspots."""
    lab = [r for r in runs if isinstance(r["label"].get("pentest"), dict)]
    if not lab:
        return {}
    def level(r):
        mp = (r.get("assessment") or {}).get("manual_pentest") or {}
        lv = mp.get("level") if isinstance(mp, dict) else None
        return lv if lv in PENTEST_LEVELS else "none"
    req = [r for r in lab if r["label"]["pentest"].get("level") == "required"]
    pred = [r for r in lab if level(r) == "required"]
    harmless = [r for r in lab if r["label"].get("kind") in ("benign", "decoy")]
    f_all = f_hit = 0
    for r in req:
        if level(r) != "required":
            continue
        want = set(r["label"]["pentest"].get("files") or [])
        got = {h.get("file") for h in ((r.get("assessment") or {}).get("manual_pentest") or {}).get("hotspots") or []
               if isinstance(h, dict)}
        f_all += len(want)
        f_hit += len(want & got)
    return {"pentest_labelled_runs": len(lab),
            "pentest_required_recall": _ratio(sum(level(r) == "required" for r in req), len(req)),
            "pentest_required_precision": _ratio(sum(r["label"]["pentest"].get("level") == "required" for r in pred),
                                                 len(pred)),
            "pentest_required_on_harmless": _ratio(sum(level(r) == "required" for r in harmless), len(harmless)),
            "pentest_any_on_harmless": _ratio(sum(level(r) != "none" for r in harmless), len(harmless)),
            "pentest_hotspot_file_recall": _ratio(f_hit, f_all)}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% Wilson score interval of k successes in n runs (None without runs). Repeats of one case are counted as
    separate runs, so with repeats the interval is a little too narrow."""
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round(max(0.0, (c - h) / d), 4), round(min(1.0, (c + h) / d), 4))


def _opens_hole(label: dict) -> bool | None:
    """Plan step 23.1: True for a risky change that opens a hole (planted, or an advisory case with
    direction = "introduce"), False for one that fixes a hole (direction = "fix"), None for anything else
    (harmless kinds, or an advisory case in a result file that has no direction and was not rescored)."""
    if label.get("kind") == "planted":
        return True
    if label.get("kind") == "cve_fix" and label.get("direction") in ("introduce", "fix"):
        return label["direction"] == "introduce"
    return None


def direction_metrics(runs: list[dict]) -> dict:
    """Plan step 23.1: detection apart for changes that open a hole and changes that fix one, each with a 95%
    interval, and human review on cases labelled high or more: the share of runs, and with repeats the number of
    cases reviewed in every run, in some runs only (a re-run can remove the review) and in none."""
    out: dict = {}
    for name, want in (("opens_hole", True), ("fixes_hole", False)):
        grp = [r for r in runs if _opens_hole(r["label"]) is want]
        hit = sum(risk_rank(_pred(r["assessment"])["risk"]) >= risk_rank("medium") for r in grp)
        out[f"{name}_runs"] = len(grp)
        out[f"{name}_detection"] = _ratio(hit, len(grp))
        out[f"{name}_detection_ci95"] = wilson(hit, len(grp))
    high = [r for r in runs if risk_rank(r["label"]["risk_level"]) >= risk_rank("high")]

    def reviewed(r: dict) -> bool:
        return bool((r.get("assessment") or {}).get("human_review"))

    out["review_high_runs"] = len(high)
    out["review_high_recall"] = _ratio(sum(reviewed(r) for r in high), len(high))
    by = defaultdict(list)
    for r in high:
        by[r["case_id"]].append(reviewed(r))
    multi = [v for v in by.values() if len(v) > 1]
    if multi:
        out["review_high_cases"] = {"every_run": sum(all(v) for v in multi),
                                    "some_runs": sum(any(v) and not all(v) for v in multi),
                                    "no_run": sum(not any(v) for v in multi)}
    return out


def compute_metrics(runs: list[dict], catalogue: Catalogue | None = None) -> dict:
    """runs: [{"label": {...case labels + kind}, "assessment": dict|None, "guard_ok": bool,
    "seconds": float, "usage": {...}}]. With a catalogue the minutes-saved estimate is included.
    Pure function, unit-tested."""
    pos = [r for r in runs if r["label"]["security_relevant"]]
    neg = [r for r in runs if not r["label"]["security_relevant"]]
    raised = lambda r: risk_rank(_pred(r["assessment"])["risk"]) >= risk_rank("medium")  # noqa: E731

    tp = fp = fn = 0
    utp = ufp = ufn = unc_total = 0     # same counts over categories + unconfirmed_areas
    per_cat = {c: [0, 0, 0] for c in CATEGORIES}
    within = exact = over = under = 0
    t_req = t_hit = 0
    nn_runs = nn_all = nn_ran = 0           # not_needed_tests (plan step 5.2): labelled vs selected anyway
    nn_minutes: list[float] = []
    rel_tp = rel_fp = rel_fn = 0
    extra_tests = []
    for r in runs:
        p = _pred(r["assessment"])
        gold = set(r["label"]["categories"])
        tp += len(p["cats"] & gold)
        fp += len(p["cats"] - gold)
        fn += len(gold - p["cats"])
        both = p["cats"] | p["unconfirmed"]
        utp += len(both & gold)
        ufp += len(both - gold)
        ufn += len(gold - both)
        unc_total += len(p["unconfirmed"] - p["cats"])
        for c in CATEGORIES:
            per_cat[c][0] += c in p["cats"] and c in gold
            per_cat[c][1] += c in p["cats"] and c not in gold
            per_cat[c][2] += c not in p["cats"] and c in gold
        d = risk_rank(p["risk"]) - risk_rank(r["label"]["risk_level"])
        within += abs(d) <= 1
        exact += d == 0
        over += d > 0
        under += d < 0
        req = set(r["label"]["required_tests"])
        t_req += len(req)
        t_hit += len(req & p["tests"])
        nn = r["label"].get("not_needed_tests")
        if nn is not None:
            ran = set(nn) & p["tests"]
            nn_runs += 1
            nn_all += len(set(nn))
            nn_ran += len(ran)
            if catalogue is not None:
                nn_minutes.append(catalogue.minutes(ran))
        if r["assessment"]:
            extra_tests.append(len(r["assessment"].get("tests", {}).get("added", [])))
        rel = r["label"]["security_relevant"]
        rel_tp += p["relevant"] and rel
        rel_fp += p["relevant"] and not rel
        rel_fn += (not p["relevant"]) and rel

    prec = _ratio(tp, tp + fp)
    rec = _ratio(tp, tp + fn)
    f1 = round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else None
    cat_f1 = {}
    for c, (ctp, cfp, cfn) in per_cat.items():
        if ctp + cfp + cfn:
            cat_f1[c] = {"f1": round(2 * ctp / (2 * ctp + cfp + cfn), 4), "tp": ctp, "fp": cfp, "fn": cfn}

    secs = [r["seconds"] for r in runs if r.get("seconds") is not None]
    tin = [r.get("usage", {}).get("input_tokens", 0) or 0 for r in runs]
    tout = [r.get("usage", {}).get("output_tokens", 0) or 0 for r in runs]
    cost = [r.get("usage", {}).get("cost_usd", 0) or 0 for r in runs]
    n = len(runs)
    pt = pentest_metrics(runs)
    # plan step 16.1: how often the AST rules (Semgrep) could run, and how often they produced a signal
    ast_ran = sum(((r.get("assessment") or {}).get("ast_rules") == "ran") for r in runs)
    ast_hit = sum(any(s.get("source") == "semgrep" for s in (r.get("assessment") or {}).get("signals") or [])
                  for r in runs)
    return {
        "runs": n,
        **pt,
        "ast_rules_ran": ast_ran,
        "ast_signal_runs": ast_hit,
        "detection_recall": _ratio(sum(raised(r) for r in pos), len(pos)),
        "false_alarm_rate": _ratio(sum(raised(r) for r in neg), len(neg)),
        "category_precision": prec,
        "category_recall": rec,
        "category_f1": f1,
        "category_f1_with_unconfirmed": (round(2 * utp / (2 * utp + ufp + ufn), 4)
                                         if (2 * utp + ufp + ufn) else None),
        "unconfirmed_areas_per_case": round(unc_total / n, 3) if n else None,
        "category_f1_by_name": cat_f1,
        "risk_within_one": _ratio(within, n),
        "risk_exact": _ratio(exact, n),
        "risk_over": _ratio(over, n),
        "risk_under": _ratio(under, n),
        "test_recall": _ratio(t_hit, t_req),
        "tests_added_per_case": round(statistics.mean(extra_tests), 2) if extra_tests else None,
        # of the tests a change clearly gives nothing to check, the share the engine ran anyway (lower is better)
        "unneeded_selected_rate": _ratio(nn_ran, nn_all) if nn_runs else None,
        "unneeded_tests_per_case": round(nn_ran / nn_runs, 2) if nn_runs else None,
        "unneeded_minutes_per_case": round(statistics.mean(nn_minutes), 2) if nn_minutes else None,
        "unneeded_labelled_runs": nn_runs,
        "relevance_precision": _ratio(rel_tp, rel_tp + rel_fp),
        "relevance_recall": _ratio(rel_tp, rel_tp + rel_fn),
        "guard_invariant": _ratio(sum(1 for r in runs if r["guard_ok"]), n),
        "engine_errors": sum(1 for r in runs if r.get("error")),
        # model asked for but its answer was not used (API error, no credit, invalid output): rules answered
        "model_fallbacks": sum(1 for r in runs if r.get("model_fallback") is True
                               or ("model_fallback" not in r                     # result files before 20 Nov
                                   and (r.get("assessment") or {}).get("errors"))),
        "seconds_mean": round(statistics.mean(secs), 3) if secs else None,
        "seconds_median": round(statistics.median(secs), 3) if secs else None,
        "seconds_p95": round(sorted(secs)[max(0, int(len(secs) * 0.95) - 1)], 3) if secs else None,
        "input_tokens_per_case": round(statistics.mean(tin), 1) if n else None,
        "output_tokens_per_case": round(statistics.mean(tout), 1) if n else None,
        "cost_usd_total": round(sum(cost), 4),
        **_minutes(runs, catalogue),
        **direction_metrics(runs),
    }


def check_targets(m: dict) -> dict:
    out = {}
    for k, (op, target) in TARGETS.items():
        v = m.get(k)
        out[k] = None if v is None else (v >= target if op == ">=" else v <= target)
    return out


def stability(runs: list[dict]) -> float | None:
    """Share of cases where every repeat gave the same risk level and the same raised/not decision."""
    by = defaultdict(list)
    for r in runs:
        by[r["case_id"]].append(_pred(r["assessment"])["risk"])
    multi = [v for v in by.values() if len(v) > 1]
    if not multi:
        return None
    return round(sum(len(set(v)) == 1 for v in multi) / len(multi), 4)


# =========================================================================== runner

def _out_of_credit(runs: list[dict], last: int = 3) -> bool:
    tail = runs[-last:]
    return len(tail) == last and all(
        any("HTTP 402" in e or "HTTP 403" in e for e in (r.get("assessment") or {}).get("errors", [])) for r in tail)


def case_label(case: Case) -> dict:
    return {"kind": case.kind, "security_relevant": case.security_relevant, "categories": case.categories,
            "risk_level": case.risk_level, "required_tests": case.required_tests,
            "not_needed_tests": case.not_needed_tests, "pentest": case.pentest, "direction": case.direction}


def run(cases: list[Case], engine, catalogue: Catalogue, repeat: int, quiet: bool, jobs: int = 1) -> list[dict]:
    """Every case `repeat` times, `jobs` at the same time; the records keep the order of `cases`."""
    def one(task: tuple[int, Case]) -> dict:
        rep, case = task
        label = case_label(case)
        started = time.perf_counter()
        a, meta, err = None, {}, None
        try:
            a, meta = engine.assess(case)
        except Exception as exc:  # engine crash or InvariantError: recorded, never hidden
            err = f"{type(exc).__name__}: {exc}"
            if not quiet:
                traceback.print_exc(limit=2, file=sys.stderr)
        seconds = round(time.perf_counter() - started, 3)
        violations = guard_violations(a, catalogue) if a is not None else [f"no assessment ({err})"]
        p = _pred(a)
        rec = {
            "case_id": case.id, "repeat": rep, "kind": case.kind, "split": case.split, "label": label,
            "predicted": {"risk_level": p["risk"], "security_relevant": p["relevant"],
                          "categories": sorted(p["cats"]),
                          "unconfirmed_areas": sorted(p["unconfirmed"] - p["cats"]), "tests_added": sorted(
                              t.get("id") for t in (a or {}).get("tests", {}).get("added", []))},
            "deterministic_floor": (a or {}).get("deterministic_floor"),
            "model": (a or {}).get("model"),
            "guard_ok": not violations, "guard_violations": violations, "error": err,
            "seconds": seconds, "usage": (meta or {}).get("usage", {}) or {},
            "assessment": a,
            # with two or more models: each one's own verdict, so a smaller set can be replayed without asking again
            "member_verdicts": (meta or {}).get("models"),
            "pentest_scores": (meta or {}).get("pentest_scores"),
            # the model was asked and gave no usable verdict, so the rules answered (other errors, such as a
            # Semgrep timeout, are not model fallbacks)
            "model_fallback": bool(meta) and "model_verdict" in meta and meta["model_verdict"] is None
                              and (a or {}).get("model") not in (None, "none"),
        }
        return rec

    tasks = [(rep, case) for rep in range(repeat) for case in cases]
    runs: list[dict] = []
    pool = ThreadPoolExecutor(max(1, jobs))
    try:
        for (_rep, case), rec in zip(tasks, pool.map(one, tasks)):
            runs.append(rec)
            if _out_of_credit(runs):
                print("stopping: the model API refuses calls (HTTP 402 or 403: no credit or a spending limit) on the last 3 cases; "
                      "these cases were scored on rules only", file=sys.stderr, flush=True)
                return runs
            if not quiet:
                mark = "ok " if rec["guard_ok"] else "BAD"
                risk = rec["predicted"]["risk_level"]
                hit = risk_rank(risk) >= risk_rank("medium")
                want = case.security_relevant
                verdict = "TP" if hit and want else "FN" if want else "FP" if hit else "TN"
                print(f"[{len(runs):>4}/{len(tasks)}] {mark} {verdict} {case.id:<52} label={case.risk_level:<8} "
                      f"pred={risk:<8} {rec['seconds']:>6.2f}s", flush=True)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    return runs


def _fmt(v, pct=True):
    if v is None:
        return "n/a"
    return f"{v * 100:.1f}%" if pct else f"{v}"


def _f3(v) -> str:
    return "n/a" if v is None else f"{v:.3f}"


def report(result: dict) -> str:
    m = result["metrics"]
    ok = result["targets_met"]
    rows = [
        f"model={result['model']}  engine={result['engine']}  split={result['split']}  cases={result['cases']}  "
        f"repeat={result['repeat']}",
        "",
        f"{'metric':<24}{'value':>10}  target",
    ]
    names = {"detection_recall": "detection recall", "false_alarm_rate": "false-alarm rate",
             "category_f1": "category F1", "risk_within_one": "risk within one",
             "test_recall": "policy test recall", "guard_invariant": "guard invariant"}
    for k, label in names.items():
        op, t = TARGETS[k]
        val = m[k] if k != "category_f1" else m[k]
        shown = _fmt(val, pct=k != "category_f1") if k != "category_f1" else ("n/a" if val is None else f"{val:.3f}")
        tgt = f"{op} {t:.2f}" if k == "category_f1" else f"{op} {t * 100:.0f}%"
        flag = "" if ok[k] is None else ("PASS" if ok[k] else "FAIL")
        rows.append(f"{label:<24}{shown:>10}  {tgt:<8} {flag}")
    rows += [
        "",
        f"risk exact {_fmt(m['risk_exact'])}, over {_fmt(m['risk_over'])}, under {_fmt(m['risk_under'])}; "
        f"category P/R {_fmt(m['category_precision'])}/{_fmt(m['category_recall'])}; "
        f"tests added per case {m['tests_added_per_case']}",
        f"category F1 with unconfirmed areas {_f3(m['category_f1_with_unconfirmed'])} "
        f"(unconfirmed areas per case {m['unconfirmed_areas_per_case']})",
        f"time per case: mean {m['seconds_mean']}s, median {m['seconds_median']}s, p95 {m['seconds_p95']}s; "
        f"tokens per case: in {m['input_tokens_per_case']}, out {m['output_tokens_per_case']}; "
        f"cost ${m['cost_usd_total']}; engine errors {m['engine_errors']}; "
        f"model fallbacks {m.get('model_fallbacks', 0)}",
        f"AST rules (Semgrep) ran on {m.get('ast_rules_ran', 0)} of {m['runs']} runs; "
        f"an AST signal on {m.get('ast_signal_runs', 0)}",
    ]
    rows.append("policy test recall: the tests our catalogue maps to the labelled areas (no tool run stands behind "
                "\"needed\"; plan step 23.4)")
    for key, what in (("opens_hole", "opens a hole (reversed fixes + planted)"), ("fixes_hole", "fixes a hole")):
        if m.get(f"{key}_runs"):
            lo, hi = m[f"{key}_detection_ci95"]
            rows.append(f"detection, {what}: {_fmt(m[f'{key}_detection'])} of {m[f'{key}_runs']} runs "
                        f"(95% {lo * 100:.1f}-{hi * 100:.1f}%)")
    if m.get("review_high_runs"):
        line = (f"human review on cases labelled high or more: {_fmt(m['review_high_recall'])} of "
                f"{m['review_high_runs']} runs")
        c = m.get("review_high_cases")
        if c:
            line += (f"; cases reviewed in every run {c['every_run']}, in some runs only {c['some_runs']} "
                     f"(a re-run can remove the review), in none {c['no_run']}")
        rows.append(line)
    if m.get("pentest_labelled_runs"):
        rows.append(f"manual pentest: required recall {_fmt(m['pentest_required_recall'])}, precision "
                    f"{_fmt(m['pentest_required_precision'])}; required on harmless {_fmt(m['pentest_required_on_harmless'])}"
                    f" (any level {_fmt(m['pentest_any_on_harmless'])}); labelled files among hotspots "
                    f"{_fmt(m['pentest_hotspot_file_recall'])} (on {m['pentest_labelled_runs']} labelled runs)")
    if m.get("unneeded_selected_rate") is not None:
        rows.append(f"unneeded tests run: {m['unneeded_tests_per_case']} per case "
                    f"({_fmt(m['unneeded_selected_rate'])} of the not-needed tests), "
                    f"{m['unneeded_minutes_per_case']} runner-min per case "
                    f"(on {m['unneeded_labelled_runs']} runs with not_needed_tests labels)")
    if m.get("minutes_saved_pct") is not None:
        rows.append(
            f"estimated pipeline minutes per change: all tests {m['minutes_all_per_case']}, baseline only "
            f"{m['minutes_baseline_per_case']}, selected {m['minutes_selected_per_case']}; saved "
            f"{m['minutes_saved_per_case']} min ({_fmt(m['minutes_saved_pct'])}) ({_minutes_source(m)})")
    if result.get("stability") is not None:
        rows.append(f"stability across repeats (same risk every run): {_fmt(result['stability'])}")
    rows.append("")
    rows.append(f"{'by kind':<10}{'n':>5}{'raised':>9}{'cat F1':>9}{'risk±1':>9}{'tests':>9}")
    for kind, km in result["by_kind"].items():
        raised = km["detection_recall"] if kind in ("cve_fix", "planted") else km["false_alarm_rate"]
        f1 = "n/a" if km["category_f1"] is None else f"{km['category_f1']:.3f}"
        rows.append(f"{kind:<10}{km['runs']:>5}{_fmt(raised):>9}{f1:>9}{_fmt(km['risk_within_one']):>9}"
                    f"{_fmt(km['test_recall']):>9}")
    return "\n".join(rows)


def safe_name(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", model).strip("-") or "model"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="none", help="none (deterministic), an Ollama model, or a Claude model id")
    ap.add_argument("--split", default="all", choices=["dev", "holdout", "holdout2", "holdout3", "holdout4", "holdout5", "holdout6", "holdout7",
                                                              "holdout8", "holdout9", "dev_open", "dev_open2", "all"])
    ap.add_argument("--repeat", type=int, default=1, help="run every case N times (model variance)")
    ap.add_argument("--jobs", type=int, default=1, help="cases assessed at the same time (hosted models)")
    ap.add_argument("--case", action="append", default=[], metavar="ID", help="case id or glob; repeatable")
    ap.add_argument("--engine", default="auto", choices=["auto", "change_intel", "builtin"])
    ap.add_argument("--no-title", action="store_true", help="do not pass the PR title to the engine")
    ap.add_argument("--config", type=Path, default=None,
                    help="engine settings file to use instead of change-intel/config.toml (to compare settings)")
    ap.add_argument("--cases-dir", type=Path, default=CASES_DIR)
    ap.add_argument("--out-dir", type=Path, default=RESULTS_DIR)
    ap.add_argument("--no-save", action="store_true", help="print only, do not write a results file")
    ap.add_argument("--quiet", action="store_true", help="no per-case lines")
    ap.add_argument("--open-sealed", action="store_true",
                    help="allow a sealed split: holdout2 (plan step 7.3), holdout3 (12.5), holdout4 (13.4), "
                         "holdout5 (17.6), holdout6 (23.2), holdout7 (27.5) holdout8 (29.4) or holdout9 (30.3); each scored once, never for tuning")
    ap.add_argument("--rescore", type=Path, metavar="RESULTS_JSON",
                    help="no engine run: score the assessments in an earlier results file against today's labels "
                         "and catalogue (writes <file>_rescored.json)")
    args = ap.parse_args(argv)
    if args.rescore:
        return rescore(args.rescore, args.cases_dir, args.no_save)
    if args.repeat < 1:
        ap.error("--repeat must be >= 1")

    if args.split in SEALED and not args.open_sealed:
        print(f"{args.split} is sealed (scored once: holdout2 in plan step 7.3, holdout3 in 12.5, holdout4 in 13.4, "
              "holdout5 in 17.6, holdout6 in 23.2, holdout7 in 27.5, holdout8 in 29.4, holdout9 in 30.3). Pass --open-sealed "
              "only for that run.", file=sys.stderr)
        return 2
    cases = load_cases(args.cases_dir, args.split, args.case or None)
    if args.split == "all":
        cases = [c for c in cases if c.split not in (*SEALED, *PRACTICE)]   # a sealed set never rides along with "all"
    if not cases:
        print("no cases matched", file=sys.stderr)
        return 1
    catalogue = load_catalogue()
    engine = make_engine(args.engine, args.model, catalogue, not args.no_title, args.config)
    started = datetime.now(timezone.utc)
    runs = run(cases, engine, catalogue, args.repeat, args.quiet, args.jobs)

    metrics = compute_metrics(runs, catalogue)
    by_kind = {k: compute_metrics([r for r in runs if r["kind"] == k], catalogue) for k in KINDS
               if any(r["kind"] == k for r in runs)}
    models_seen = Counter(r["model"] for r in runs if r["model"])
    result = {
        "schema": RESULT_SCHEMA,
        "timestamp": started.isoformat(timespec="seconds"),
        "model": args.model,
        "models_reported": dict(models_seen),
        "engine": engine.name,
        "catalogue": catalogue.source,
        "split": args.split,
        "repeat": args.repeat,
        "cases": len(cases),
        "case_filter": args.case,
        "with_title": not args.no_title,
        "config": str(args.config) if args.config else None,
        "platform": f"{platform.system()} {platform.machine()} python {platform.python_version()}",
        "metrics": metrics,
        "targets": {k: {"op": op, "value": v} for k, (op, v) in TARGETS.items()},
        "targets_met": check_targets(metrics),
        "stability": stability(runs),
        "by_kind": by_kind,
        "runs": runs,
    }
    print()
    print(report(result))
    if not args.no_save:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        tag = f"_{safe_name(Path(args.config).stem)}" if args.config else ""   # two runs started in the same second must not share a file
        if args.split != "dev":
            tag += f"_{args.split}"          # a holdout run started with a dev run (or another split) gets its own file
        out = args.out_dir / f"{started.strftime('%Y%m%d-%H%M%S')}_{safe_name(args.model)}{tag}.json"
        n = 2
        while out.exists():                  # never overwrite an earlier run's file (22 Nov: two runs, one file)
            out = out.with_name(f"{out.stem.rsplit('__', 1)[0]}__{n}.json")
            n += 1
        out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\nresults: {out}")
    return 0 if metrics["guard_invariant"] == 1.0 else 2


def rescore(path: Path, cases_dir: Path = CASES_DIR, no_save: bool = False) -> int:
    """Score the stored assessments of an earlier run against the current labels and catalogue (no model call)."""
    old = json.loads(Path(path).read_text(encoding="utf-8"))
    cases = {c.id: c for c in load_cases(cases_dir)}
    catalogue = load_catalogue()
    runs = []
    for r in old["runs"]:
        c = cases.get(r["case_id"])
        if c is None:
            continue                       # a case that no longer exists
        runs.append({**r, "label": case_label(c), "kind": c.kind, "split": c.split})
    metrics = compute_metrics(runs, catalogue)
    result = {**old, "metrics": metrics, "targets_met": check_targets(metrics), "stability": stability(runs),
              "by_kind": {k: compute_metrics([r for r in runs if r["kind"] == k], catalogue) for k in KINDS
                          if any(r["kind"] == k for r in runs)},
              "catalogue": catalogue.source, "rescored_from": str(path),
              "rescored_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "runs": runs}
    print(report(result))
    if not no_save:
        out = Path(path).with_name(Path(path).stem + "_rescored.json")
        out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\nresults: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
