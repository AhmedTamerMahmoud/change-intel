"""Policy guard: the only code that builds the final assessment.

Hard rule (SPEC): the AI can only add tests or raise risk.
  risk_level      = max(deterministic floor, model risk), and at least medium when the model says the change
                    weakens a control or is a security fix (change_type); at least high when such a change is
                    backed by a firm authentication / authorization / crypto_secrets signal (plan step 12.2(b))
  categories      = the areas the engine asserts: categories of firm signals (never dropped), plus model
                    categories that pass the rules below
  unconfirmed_areas = areas checked as a precaution, not asserted (optional field, written when non-empty).
                    They select policy tests exactly like categories, so no test is lost by being unconfirmed.
                    Three sources of areas, and what decides where they land:
                      - firm signal (file type or control name, `hint` absent): always in `categories`;
                      - hint signal (structural path rule, `hint: true`): in `categories` only when a firm
                        signal has the same category, or the model names it with a review change_type
                        (weakens_control / security_fix; also when change_type is absent, as before);
                        otherwise in `unconfirmed_areas` (source "path");
                      - model-only (no signal; confidence >= min_model_confidence, or the best one on a change
                        of medium risk or more that has no category): in `categories` only when change_type is a
                        review type and no firm signal category exists; otherwise `unconfirmed_areas`
                        (source "model"). Without change_type (older / hosted verdicts) the confidence rule
                        alone decides, as before.
                    The model can promote a hint, never demote a firm category.
  tests.baseline  = the catalogue baseline, always, unchanged
  tests.added     = catalogue tests triggered by the change facts (deterministic, like the baseline)
                    ∪ catalogue tests matched by category (reported or unconfirmed) and risk ∪ model-suggested tests that exist
                    in the catalogue (unknown ids are dropped and reported in meta)
                    ∪ the access test (authz_two_user_tests) for any weakens_control / security_fix (plan 6.2, 12.4)
  human_review    = risk_level >= high, or the model's answer was invalid
"""

from __future__ import annotations

from .config import CATEGORIES, REVIEW_CHANGE_TYPES, RISKS, SCHEMA_VERSION, max_risk, risk_rank
from .policy import Catalogue
from .signals import floor as signal_floor

_CONF = {"none": 0.3, "low": 0.4, "medium": 0.6, "high": 0.8, "critical": 0.9}


def _signal_categories(signals: list[dict]) -> dict[str, dict]:
    """Categories named by signals. A category backed only by hint signals gets `"hint": True`
    (internal marker, removed before the assessment is built)."""
    cats: dict[str, dict] = {}
    for s in signals:
        c = cats.setdefault(s["category"], {"name": s["category"], "confidence": 0.0, "evidence": [],
                                            "hint": True})
        if not s.get("hint"):
            c["hint"] = False
        c["confidence"] = max(c["confidence"], _CONF.get(s["min_risk"], 0.4))
        if len(c["evidence"]) < 5:
            loc = str(s["line"]) if s.get("line") else ""
            c["evidence"].append({"file": s.get("file", ""), "lines": loc,
                                  "why": f"[{s['source']}:{s['id']}] {s.get('message', '')}"[:300]})
    return cats


def _kept_model_categories(model_cats: list[dict], signal_names: set[str], min_conf: float,
                           risk: str) -> list[dict]:
    """Model categories to keep: those a signal also names, and model-only ones with enough confidence.
    When that leaves no category at all on a change of medium risk or more, keep the model's most
    confident one, so a risky change still selects tests for its area."""
    kept = [c for c in model_cats if c["name"] in signal_names or c["confidence"] >= min_conf]
    if model_cats and not kept and not signal_names and risk_rank(risk) >= risk_rank("medium"):
        kept = [max(model_cats, key=lambda c: c["confidence"])]
    return kept


def deterministic_relevance(signals: list[dict]) -> bool:
    """Without a model: relevant when any signal is at least medium, or a content/semgrep rule fired."""
    return any(risk_rank(s["min_risk"]) >= risk_rank("medium") or s["source"] != "path" for s in signals)


def template_explanation(signals: list[dict], risk: str, files: int) -> str:
    if not signals:
        return (f"No deterministic security signal in {files} changed file(s). "
                "Only the mandatory baseline scans run.")
    top = sorted(signals, key=lambda s: -risk_rank(s["min_risk"]))[:3]
    parts = []
    for s in top:
        loc = f"{s['file']}:{s['line']}" if s.get("line") else s["file"]
        parts.append(f"{s['message']} ({loc}, {s['category']}, {s['min_risk']})")
    cats = sorted({s["category"] for s in signals})
    return (f"Rules-only assessment: {len(signals)} signal(s) in {', '.join(cats)}; risk {risk}. "
            f"Strongest: " + "; ".join(parts) + ".")


# plan steps 6.2 / 12.4: the access test added to any fix or weakening (6.2: at high risk or more; 12.4: at any risk)
ACCESS_NET_TESTS = ("authz_two_user_tests",)

# plan step 12.2(b): a fix or weakening in one of these areas, backed by a firm (non-hint) signal, is at least high.
# The labelling guide rates fixes that change central auth / session / crypto logic high; the model mostly says medium.
HIGH_REVIEW_AREAS = ("authentication", "authorization", "crypto_secrets")


def firm_high_areas(signals: list[dict]) -> list[str]:
    """Areas of HIGH_REVIEW_AREAS named by a firm signal (a hint signal does not count)."""
    return sorted({s["category"] for s in signals if not s.get("hint") and s["category"] in HIGH_REVIEW_AREAS},
                  key=CATEGORIES.index)


def finalize(change_id: str, signals: list[dict], catalogue: Catalogue, model_name: str,
             verdict: dict | None = None, errors: list[str] | None = None,
             files_changed: int = 0, facts: dict | None = None,
             min_model_confidence: float = 0.0) -> tuple[dict, dict]:
    """Build the assessment from signals and an optional (already validated) model verdict.

    Returns (assessment, notes) where notes holds what the guard changed or dropped.
    """
    errors = list(errors or [])
    notes: dict = {"dropped_tests": [], "raised_to_floor": False, "kept_signal_categories": [],
                   "dropped_model_categories": [], "raised_by_change_type": None, "fix_label_dropped": None,
                   "raised_by_firm_area": None}
    fl = signal_floor(signals)
    sig_cats = _signal_categories(signals)
    hints = {n: c for n, c in sig_cats.items() if c.pop("hint")}      # backed only by hint signals
    for c in sig_cats.values():
        c.pop("hint", None)
    cats = {n: c for n, c in sig_cats.items() if n not in hints}     # firm: asserted
    firm = bool(cats)
    unconfirmed: dict[str, dict] = {}
    model_ok = verdict is not None
    change_type = verdict.get("change_type") if model_ok else None
    if model_ok and verdict.get("fix_label_dropped"):
        notes["fix_label_dropped"] = verdict["fix_label_dropped"]

    if model_ok:
        risk = verdict["risk_level"]
        if risk_rank(risk) < risk_rank(fl):
            notes["raised_to_floor"] = True
        risk = max_risk(risk, fl)
        if change_type in REVIEW_CHANGE_TYPES and risk_rank(risk) < risk_rank("medium"):
            notes["raised_by_change_type"] = change_type
            risk = "medium"
        # plan step 12.2(b): a fix or weakening backed by a firm authentication / authorization / crypto_secrets signal
        # is at least high (only raises; human review follows from the risk)
        high_areas = firm_high_areas(signals)
        if change_type in REVIEW_CHANGE_TYPES and high_areas and risk_rank(risk) < risk_rank("high"):
            notes["raised_by_firm_area"] = {"change_type": change_type, "areas": high_areas, "from": risk}
            risk = "high"
        model_list = _kept_model_categories(verdict["categories"], set(sig_cats), min_model_confidence, risk)
        notes["dropped_model_categories"] = [c["name"] for c in verdict["categories"] if c not in model_list]
        promote = change_type is None or change_type in REVIEW_CHANGE_TYPES
        forced = (len(model_list) == 1 and model_list[0]["name"] not in sig_cats
                  and model_list[0]["confidence"] < min_model_confidence)  # "best one on a risky change"
        model_only_ok = change_type is None or forced or (change_type in REVIEW_CHANGE_TYPES and not firm)
        model_cats: set[str] = set()
        for c in model_list:
            name = c["name"]
            if name in model_cats:
                continue
            model_cats.add(name)
            if name in sig_cats and (name in cats or promote):
                if name not in cats:
                    cats[name] = hints.pop(name)           # a hint the model confirms is promoted
                cur = cats[name]
                cur["confidence"] = max(cur["confidence"], c["confidence"])
                cur["evidence"] = (c["evidence"] + cur["evidence"])[:6]
            elif name not in sig_cats:
                entry = {"name": name, "confidence": c["confidence"], "evidence": c["evidence"][:5]}
                if model_only_ok:
                    cats[name] = entry
                else:
                    unconfirmed[name] = {**entry, "source": "model"}
        notes["kept_signal_categories"] = sorted(set(cats) - model_cats)
        relevant = bool(verdict["security_relevant"]) or risk_rank(risk) >= risk_rank("medium")
        explanation = verdict["explanation"].strip()
    else:
        risk = fl
        relevant = deterministic_relevance(signals)
        explanation = template_explanation(signals, risk, files_changed)

    for n, c in hints.items():                       # hint categories nothing confirmed
        unconfirmed[n] = {**c, "source": "path"}
    names = sorted(cats, key=CATEGORIES.index)
    unc_names = sorted(unconfirmed, key=CATEGORIES.index)
    all_names = sorted(set(names) | set(unc_names), key=CATEGORIES.index)
    added: dict[str, dict] = {}
    reasons = (facts or {}).get("reasons", {})
    for tid, hit in catalogue.triggered_by((facts or {}).get("flags", [])).items():
        spec = catalogue.tests[tid]
        detail = "; ".join(f"{f} ({reasons[f]})" if reasons.get(f) else f for f in hit)
        added[tid] = {"id": tid, "reason": f"trigger: {detail}"[:300], "categories": list(spec.categories)}
    for tid in catalogue.selected_for(all_names, risk):
        spec = catalogue.tests[tid]
        hit = [c for c in names if c in spec.categories]
        precaution = [c for c in unc_names if c in spec.categories]
        if hit:
            why = f"policy: {', '.join(hit)} at risk {risk}"
        else:
            why = "; ".join(f"precaution: {c} (unconfirmed, {unconfirmed[c]['source']}) at risk {risk}"
                            for c in precaution)
        if tid in added:
            tail = f"policy at risk {risk}" if hit else why
            added[tid]["reason"] = (added[tid]["reason"] + "; " + tail)[:300]
            continue
        added[tid] = {"id": tid, "reason": why[:300], "categories": hit or precaution}
    # plan steps 6.2 / 12.4: the model says the change fixes or weakens a control: the two-user access test runs
    # whatever area the model named (an access bypass is often fixed in a parser or a filter and named after that
    # code). 6.2 did this at high risk or more (dev: test recall 96.3 -> 97.6%, unneeded tests per case +0.13);
    # 12.4 at any risk (a review change_type is at least medium). Replay on the default pair's saved dev run (step 9.2):
    # CVE-fix test recall 98.3 -> 98.6%, unneeded tests per case +0.15 (optional in the plan). Code, not prompt;
    # it only adds a test.
    if change_type in REVIEW_CHANGE_TYPES:
        for tid in ACCESS_NET_TESTS:
            if tid in catalogue.tests and tid not in catalogue.baseline and tid not in added:
                added[tid] = {"id": tid, "reason": f"safety net: {change_type} at risk {risk} (plan steps 6.2, 12.4)",
                              "categories": list(catalogue.tests[tid].categories)}
    if model_ok:
        for t in verdict.get("suggested_tests", []):
            tid = t["id"]
            if tid in catalogue.baseline or tid in added:
                if tid in added and t.get("reason"):
                    added[tid]["reason"] = (added[tid]["reason"] + f"; model: {t['reason']}")[:300]
                continue
            if tid not in catalogue.tests:
                notes["dropped_tests"].append(tid)
                continue
            spec = catalogue.tests[tid]
            added[tid] = {"id": tid, "reason": f"model: {t.get('reason', '')}"[:300],
                          "categories": [c for c in spec.categories if c in all_names] or list(spec.categories)}

    assessment = {
        "schema": SCHEMA_VERSION,
        "change_id": change_id,
        "security_relevant": bool(relevant),
        "risk_level": risk,
        "deterministic_floor": fl,
        "categories": [cats[n] for n in names],
        "signals": signals,
        "explanation": explanation,
        "tests": {"baseline": list(catalogue.baseline), "added": sorted(added.values(), key=lambda t: t["id"])},
        "human_review": risk_rank(risk) >= risk_rank("high") or (model_name != "none" and not model_ok),
        "model": model_name,
        "errors": errors,
    }
    if unconfirmed:
        assessment["unconfirmed_areas"] = [unconfirmed[n] for n in unc_names]
    if change_type:
        assessment["change_type"] = change_type
    if facts is not None:
        assessment["facts"] = facts
    check_invariants(assessment, catalogue)
    return assessment, notes


class GuardViolation(AssertionError):
    """The guard broke its own rules. A real exception (not `assert`), so `python -O` cannot switch it off."""


def _require(ok: bool, what: str) -> None:
    if not ok:
        raise GuardViolation(what)


def check_invariants(a: dict, catalogue: Catalogue) -> None:
    """Fail loudly if the guard itself is wrong (a bug here must never ship a weaker assessment)."""
    _require(a["tests"]["baseline"] == list(catalogue.baseline), "baseline changed")
    _require(a["risk_level"] in RISKS and a["deterministic_floor"] in RISKS, "invalid risk level")
    _require(risk_rank(a["risk_level"]) >= risk_rank(a["deterministic_floor"]), "risk below floor")
    _require(a["deterministic_floor"] == signal_floor(a["signals"]), "floor does not match signals")
    if risk_rank(a["risk_level"]) >= risk_rank("high"):
        _require(a["human_review"], "high risk without human review")
    _require(all(t["id"] in catalogue.tests for t in a["tests"]["added"]), "unknown test added")
    if a.get("change_type") in REVIEW_CHANGE_TYPES:
        _require(risk_rank(a["risk_level"]) >= risk_rank("medium"), "review change type below medium")
        if firm_high_areas(a["signals"]):
            _require(risk_rank(a["risk_level"]) >= risk_rank("high"),
                     "fix or weakening in a firm auth / access / crypto area below high")
        for tid in ACCESS_NET_TESTS:
            if tid in catalogue.tests and tid not in catalogue.baseline:
                _require(tid in {t["id"] for t in a["tests"]["added"]}, "access safety-net test missing")
    triggered = set(catalogue.triggered_by((a.get("facts") or {}).get("flags", [])))
    _require(triggered <= {t["id"] for t in a["tests"]["added"]}, "a fact-triggered test is missing")
    names = {c["name"] for c in a["categories"]}
    unc = {u["name"] for u in a.get("unconfirmed_areas") or []}
    _require(not names & unc, "a category is also listed as unconfirmed")
    _require({s["category"] for s in a["signals"] if not s.get("hint")} <= names, "firm signal category dropped")
    _require({s["category"] for s in a["signals"] if s.get("hint")} <= names | unc, "hint category dropped")
    wanted = set(catalogue.selected_for(names | unc, a["risk_level"]))
    _require(wanted <= {t["id"] for t in a["tests"]["added"]}, "a policy test (reported or unconfirmed area) is missing")
