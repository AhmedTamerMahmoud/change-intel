"""Glue: change -> signals -> (model) -> guard -> assessment.json."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import effect, ensemble
from .agent import ask_borderline, assess_with_model, is_borderline
from .change import Change
from .config import Settings, load_settings, risk_rank
from .facts import extract as extract_facts
from .guard import finalize
from .llm import LLMError, OpenRouterProvider, PairProvider, Provider, provider_for
from .policy import load_catalogue
from .manual_qa import triage as qa_triage
from . import pentest_model, qa_context, qa_model
from .pentest import triage as pentest_triage
from .signals import ast_rules_state, collect
from .signals import floor as signal_floor


def assess_change(change: Change, model: str = "none", settings: Settings | None = None,
                  provider: Provider | None = None, security_model: bool = True) -> tuple[dict, dict]:
    """Assess one change. Returns (assessment, meta). Never raises for model problems: a failed model
    run falls back to the rules-only result with human_review = true and the error recorded.
    security_model=False keeps the security verdict rules-only and uses the model only for the optional QA question
    (the QA scorer: the QA triage reads none of the security output)."""
    s = settings or load_settings()
    t0 = time.monotonic()
    catalogue = load_catalogue(s.policy_file)
    signals, notes = collect(change, s.rules_dir, s.semgrep, s.ast_pairing)
    facts = extract_facts(change)
    errors = list(notes)
    if catalogue.source.startswith("built-in"):
        errors.append(f"test catalogue not found ({s.policy_file}); using the default baseline")

    meta: dict = {"usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}, "model": model,
                  "files": len(change.files), "signals": len(signals)}
    verdict = None
    if provider is None and model not in ("", "none"):
        try:
            provider = provider_for(model, s.ollama, s.anthropic, s.openrouter)   # 'a+b' -> PairProvider
        except LLMError as exc:
            errors.append(str(exc))
    model_name = getattr(provider, "name", None) or (model if model not in ("",) else "none")
    if not security_model:
        model_name = "none"
    attack = ThreadPoolExecutor(1).submit(_pentest_question, provider, change, s) \
        if provider is not None and security_model and s.agent.pentest_scorers else None       # at the same time as the verdict
    if provider is not None and security_model:
        n = getattr(provider, "pair_size", 0) or 0      # read through wrappers (recorders) too

        def run_one(i: int | None):
            PairProvider.member(i)
            try:
                name = provider.name
                try:
                    v, errs, m = assess_with_model(provider, change, signals, catalogue, s.agent, facts)
                except Exception as exc:  # any provider/agent bug: rules-only result + human review, never a crash
                    v, errs, m = None, [f"model run failed: {type(exc).__name__}: {str(exc)[:200]}"], \
                        {"usage": {"input_tokens": 0, "output_tokens": 0}}
                cost = provider.cost(m["usage"]) if hasattr(provider, "cost") else 0.0
                return name, v, errs, m, cost
            finally:
                PairProvider.member(None)

        if not n:
            _name, verdict, model_errors, m, cost = run_one(None)
            errors += model_errors
            meta["usage"] = {**m["usage"], "cost_usd": cost}
            meta.update({k: v for k, v in m.items() if k != "usage"})
        else:
            # two models together (plan step 9): each in its own thread, verdicts merged adds-only. One model
            # failing is not a fallback: its error is recorded and the other's verdict stands.
            results = ensemble.run_parallel([lambda i=i: run_one(i) for i in range(n)])
            usage: dict = {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
            for name, _v, model_errors, m, cost in results:
                errors += [f"{name}: {e}" for e in model_errors]
                for k in ("input_tokens", "output_tokens"):
                    usage[k] += m["usage"].get(k, 0) or 0
                usage["cost_usd"] = round(usage["cost_usd"] + (cost if isinstance(cost, (int, float)) else 0.0), 6)
            meta["usage"] = usage
            meta["model_seconds"] = max(m.get("model_seconds", 0) for *_x, m, _c in results)
            meta["models"] = [{"model": name, "verdict": v} for name, v, _e, _m, _c in results]
            verdict = ensemble.merge_verdicts([v for _n, v, _e, _m, _c in results])
        member_verdicts = [verdict] if not n else [v for _n, v, _e, _m, _c in results]
        if s.agent.borderline_question and is_borderline(verdict, member_verdicts):
            _borderline(provider, n, change, signals, catalogue, s, facts, verdict, meta)
    asked: dict = {}
    if attack is not None:
        try:
            asked = attack.result()
        except Exception as exc:  # a help, never a reason to fail the assessment
            errors.append(f"manual pentest scores: {type(exc).__name__}: {str(exc)[:200]}")
        errors += asked.get("errors", [])
        for usage, cost in asked.get("usage", []):
            _add_usage(meta, usage, cost)
        meta["pentest_scores"] = asked.get("answers", [])
    withdrawn = None
    if verdict is not None and verdict["risk_level"] != "none" and effect.nothing_differs(change):       # plan step 22.3: proven in code, no model asked
        withdrawn, verdict = verdict, effect.withdraw(verdict)
    elif verdict is not None and asked:
        confirmed = _confirm_fix(verdict, asked, signals, s.agent.fix_confirm_at)
        if confirmed is not verdict:
            withdrawn, verdict = verdict, confirmed
        verdict = _hole_warning(verdict, asked, s.agent.hole_raises_at)
    assessment, guard_notes = finalize(change.id, signals, catalogue, model_name, verdict, errors,
                                       files_changed=len(change.files), facts=facts,
                                       min_model_confidence=s.agent.min_model_category_confidence)
    assessment["ast_rules"] = ast_rules_state(change, s.rules_dir, s.semgrep, notes)
    mp = pentest_triage(assessment, change)          # plan step 17.2: advice only, changes nothing else
    if mp is not None:
        mp = _pentest_level(mp, asked, change, assessment, s.agent)
        if provider is not None and s.agent.pentest_model and mp["hotspots"]:
            mp = _pentest_model(provider, change, signals, mp, meta, assessment.setdefault("errors", []), s.agent)
        assessment["manual_pentest"] = mp
    mq = qa_triage(assessment, change)               # plan step 19.3: advice only, reads no security output
    if mq is not None and provider is not None and s.agent.qa_model:
        mq = _qa_model(provider, change, signals, mq, meta, assessment.setdefault("errors", []),
                       s.agent.qa_model_max_level, s.agent, s.openrouter)
    if mq is not None:
        assessment["manual_qa"] = mq
    meta["guard"] = guard_notes
    meta["model_verdict"] = verdict
    if withdrawn is not None:
        meta["withdrawn_verdict"] = withdrawn
    meta["seconds"] = round(time.monotonic() - t0, 2)
    return assessment, meta


def _writers(provider, cfg) -> int:
    """How many models of a pair (or more) are asked for QA / pentest text: a third voice only judges the security question."""
    return min(getattr(provider, "pair_size", 0) or 0, max(1, cfg.text_models) if cfg is not None else 2)


def _qa_panel(provider, cfg, openrouter) -> dict:
    """{model: weight} to score with, or {} when this run's models are not the ones the cut-offs were fitted for."""
    members = [m for m in (getattr(provider, "members", None) or [])]
    panel = dict(getattr(cfg, "qa_panel", None) or {})
    ok = members and all(isinstance(m, OpenRouterProvider) and m.model in panel for m in members)
    return panel if ok and openrouter is not None and cfg.qa_thinking else {}


def _qa_scores(panel: dict, change: Change, signals, ctx, cfg, openrouter, meta: dict, errors: list, size: int):
    """The level from the panel's scores: (level, one answer to explain a "no test") or None when too few models answered."""
    def one(model):
        p = OpenRouterProvider(model, openrouter)
        raw, usage, err = qa_model.score(p, change, signals, size, ctx)
        return model, raw, usage, p.cost(usage) if usage else 0.0, err
    got = []
    for model, raw, usage, cost, err in ensemble.run_parallel([lambda m=m: one(m) for m in panel]):
        _add_usage(meta, usage, cost)
        if raw is None:
            errors.append(f"manual QA scores ({model}): {err}")
        else:
            got.append((model, raw))
    if len(got) < min(2, len(panel)):
        return None
    level, need, must = qa_model.level_of([(d, panel[m]) for m, d in got], cfg.qa_need_at, cfg.qa_must_at, cfg.qa_panel_max_level)
    meta["qa_scores"] = {"need": need, "must": must, "level": level, "models": {m: [d["need"], d["must"]] for m, d in got}}
    nearest = min((d for _, d in got), key=lambda d: abs(d["need"] - need))
    return level, nearest


def _add_usage(meta: dict, usage: dict, cost) -> None:
    u = meta.setdefault("usage", {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
    for k in ("input_tokens", "output_tokens"):
        u[k] = (u.get(k) or 0) + (usage.get(k) or 0)
    if isinstance(cost, (int, float)) and isinstance(u.get("cost_usd"), (int, float)):
        u["cost_usd"] = round(u["cost_usd"] + cost, 6)


def _qa_model(provider, change: Change, signals, mq: dict, meta: dict, errors: list, max_level: str,
              cfg=None, openrouter=None) -> dict:
    """Optional QA question to every model (each in its own thread for a pair); answers only add to `mq`."""
    n = _writers(provider, cfg)
    small = getattr(provider, "small", False)
    try:
        ctx = qa_context.build(change, 0 if small or cfg is None else cfg.qa_context_chars)
    except Exception as exc:  # a help, never a reason to fail the assessment
        errors.append(f"manual QA context: {type(exc).__name__}: {str(exc)[:200]}")
        ctx = qa_context.QaContext()
    size = cfg.small_inline_diff_chars if small and cfg is not None else 12000

    think = bool(cfg is not None and getattr(cfg, "qa_thinking", False))

    panel = _qa_panel(provider, cfg, openrouter) if cfg is not None else {}
    scored = _qa_scores(panel, change, signals, ctx, cfg, openrouter, meta, errors, size) if panel else None
    decided = ""
    if scored:
        decided = max(scored[0], mq["level"], key=qa_model.LEVELS.index)     # adds only: the fixed rules' level stays
        if decided == "none":                           # no test: one plain reason, and no text to pay for
            return qa_model.no_test(mq, scored[1], change, ctx)

    def one(i, drafts=None):
        PairProvider.member(i)
        try:
            raw, usage, err = qa_model.ask(provider, change, signals, size, ctx, think, drafts, decided)
            cost = provider.cost(usage) if hasattr(provider, "cost") and usage else 0.0
            return raw, usage, cost, err
        finally:
            PairProvider.member(None)
    results = ensemble.run_parallel([lambda i=i: one(i) for i in (range(n) if n else [None])])
    drafts = [raw for raw, _, _, _ in results if raw is not None and not raw.get("cut")]
    senior = bool(n > 1 and cfg is not None and cfg.qa_senior and len(drafts) == n)
    if senior:                                  # one more look: the first model settles what the drafts say
        results = [*results, one(0, drafts)]
    answers = []
    for raw, usage, cost, err in results:
        _add_usage(meta, usage, cost)
        if decided and raw is not None:
            raw["level"] = decided             # an answer that argues with the level still tells where to look
        if err:
            errors.append(f"manual QA model question: {err}")      # recorded; the rules' triage stands
        answers.append(qa_model.validate(raw, change, ctx, qa_model.author_words(change)) if raw is not None else None)
    meta["qa_model"] = answers
    if decided:                                 # the scores set the level, the answers only carry the words
        told = [a for a in answers if a]
        final = answers[-1] if senior else None
        final = qa_model.borrow_plans(final, told[:-1]) if final else max(
            told, key=lambda a: sum(1 for h in a["hotspots"] if h.get("plan")), default=None)
        return qa_model.settle(mq, final, scored[0], decided, change)
    if senior:
        final = answers[-1]
        meta["qa_drafts"] = [a["level"] if a else None for a in answers[:-1]]
        if final is not None:
            return qa_model.merge(mq, [qa_model.borrow_plans(final, answers[:-1])], max_level)
        answers = answers[:-1]                  # no final answer: what both drafts agree on, as before
    return qa_model.merge(mq, answers, max_level)


def _pentest_question(provider, change: Change, s: Settings) -> dict:
    """Plan step 27.2: the scorers' answers about this change, whatever its risk. {} when nobody is asked."""
    members = [m for m in (getattr(provider, "members", None) or [provider]) if isinstance(m, OpenRouterProvider)]
    models = [m for m in s.agent.pentest_scorers if any(x.model == m for x in members)]
    if not models or not pentest_model.has_code(change):
        return {}
    out = {"answers": [], "asked": len(models) * max(1, s.agent.pentest_asks), "errors": [], "usage": [], "ctx": qa_context.QaContext()}
    try:
        out["ctx"] = qa_context.build(change, s.agent.qa_context_chars)
    except Exception as exc:  # a help, never a reason to fail the assessment
        out["errors"].append(f"manual pentest context: {type(exc).__name__}: {str(exc)[:200]}")

    def one(model):
        p = OpenRouterProvider(model, s.openrouter)
        raw, usage, err = pentest_model.score(p, change, [], 12000, out["ctx"])
        return model, raw, usage, p.cost(usage) if usage else 0.0, err
    for model, raw, usage, cost, err in ensemble.run_parallel([lambda m=m: one(m) for m in models for _ in range(max(1, s.agent.pentest_asks))]):
        out["usage"].append((usage, cost))
        if raw is None:
            out["errors"].append(f"manual pentest scores ({model}): {err}")
        else:
            out["answers"].append(raw)
    return out


def _confirm_fix(verdict: dict, asked: dict, signals: list[dict], at: float) -> dict:
    """Plan step 29.3: a "security fix" that only the models see, where the scorers find no hole in the old code and none in the
    new, is the models' own claim taken back: risk low. Never below the rules' floor, never from high, never for a weakened
    control; the areas and tests the models named still select tests."""
    got = asked.get("answers") or []
    if not at or len(got) * 2 <= asked.get("asked", 0) or verdict.get("change_type") != "security_fix" \
            or risk_rank(verdict["risk_level"]) > risk_rank("medium") or risk_rank(signal_floor(signals)) >= risk_rank("medium") \
            or any(sum(a[k] for a in got) / len(got) >= at for k in ("hole", "closed")):
        return verdict
    risk = "none" if verdict["risk_level"] == "none" else "low"
    return {**verdict, "risk_level": risk, "change_type": "security_neutral", "explanation":
            f"It looks like a security fix, but no attack was found on the code before or after it. {verdict.get('explanation', '')}".strip()}


def _hole_warning(verdict: dict, asked: dict, at: float) -> dict:
    """Plan step 28.1: when the scorers find it likely that the change opens a hole, the risk is at least medium. Raises only."""
    got = asked.get("answers") or []
    hole = sum(a["hole"] + a["need"] for a in got) / (2 * len(got)) if got else 0.0
    if not at or hole < at or verdict["risk_level"] not in ("none", "low"):
        return verdict
    why = pentest_model.attack_of(max(got, key=lambda a: a["hole"]))
    return {**verdict, "risk_level": "medium", "security_relevant": True,
            "explanation": f"A separate look at how this change could be attacked raised the risk: {why} "
                           f"{verdict.get('explanation', '')}".strip()}


def _pentest_level(mp: dict, asked: dict, change: Change, assessment: dict, cfg) -> dict:
    """The rules' pentest triage with the scorers' answers: the level no longer hangs on the security verdict alone."""
    got = asked.get("answers") or []
    if not got:
        return mp
    mp = pentest_triage(assessment, change, scored=True) or mp
    may_lower = len(got) * 2 > asked["asked"] and assessment.get("risk_level") not in ("high", "critical")
    return pentest_model.raise_level(mp, got, change, asked["ctx"], cfg.pentest_consider_at, cfg.pentest_require_at,
                                     cfg.pentest_lower_under if may_lower else 0.0, cfg.pentest_agree_at)


def _pentest_model(provider, change: Change, signals, mp: dict, meta: dict, errors: list, cfg) -> dict:
    """Plan step 26.7: every model writes what to try at the places the rules chose; the rules' text stays where none of
    the answers is backed by the code."""
    n = _writers(provider, cfg)
    small = getattr(provider, "small", False)
    try:
        ctx = qa_context.build(change, 0 if small else cfg.qa_context_chars)
    except Exception as exc:  # a help, never a reason to fail the assessment
        errors.append(f"manual pentest context: {type(exc).__name__}: {str(exc)[:200]}")
        ctx = qa_context.QaContext()
    size = cfg.small_inline_diff_chars if small else 12000

    def one(i):
        PairProvider.member(i)
        try:
            raw, usage, err = pentest_model.ask(provider, change, signals, mp, size, ctx, True)
            return raw, usage, provider.cost(usage) if hasattr(provider, "cost") and usage else 0.0, err
        finally:
            PairProvider.member(None)
    results = ensemble.run_parallel([lambda i=i: one(i) for i in (range(n) if n else [None])])
    u = meta.setdefault("usage", {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
    answers = []
    for raw, usage, cost, err in results:
        for k in ("input_tokens", "output_tokens"):
            u[k] = (u.get(k) or 0) + (usage.get(k) or 0)
        if isinstance(cost, (int, float)) and isinstance(u.get("cost_usd"), (int, float)):
            u["cost_usd"] = round(u["cost_usd"] + cost, 6)
        if err:
            errors.append(f"manual pentest model question: {err}")
        answers.append(pentest_model.validate(raw, change, mp, ctx, pentest_model.author_words(change)) if raw is not None else None)
    meta["pentest_model"] = answers
    return pentest_model.merge(mp, answers, cfg.pentest_cut or None)


def _borderline(provider, n: int, change: Change, signals, catalogue, s: Settings, facts, verdict: dict,
                meta: dict) -> None:
    """Plan step 12.3: ask every model (each in its own thread for a pair) who reaches the changed code; any answer
    "high" raises a medium verdict to high. Usage is added to the run's usage."""
    def one(i):
        PairProvider.member(i)
        try:
            answer, usage = ask_borderline(provider, change, signals, catalogue, s.agent, facts, verdict)
            cost = provider.cost(usage) if hasattr(provider, "cost") else 0.0
            return answer, usage, cost
        finally:
            PairProvider.member(None)
    results = ensemble.run_parallel([lambda i=i: one(i) for i in (range(n) if n else [None])])
    u = meta.setdefault("usage", {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
    for _a, usage, cost in results:
        for k in ("input_tokens", "output_tokens"):
            u[k] = (u.get(k) or 0) + (usage.get(k) or 0)
        if isinstance(cost, (int, float)) and isinstance(u.get("cost_usd"), (int, float)):
            u["cost_usd"] = round(u["cost_usd"] + cost, 6)
    answers = [a for a, _u, _c in results]
    raised = any(a and a["risk"] == "high" for a in answers) and verdict["risk_level"] == "medium"
    verdict["borderline"] = {"answers": answers, "raised": raised}
    if raised:
        verdict["risk_level"] = "high"
        verdict["security_relevant"] = True


def change_from_spec(spec: dict) -> Change:
    """Benchmark/library input: {"diff": path} or {"repo", "base", "head"}, plus optional "id", "description"."""
    desc = spec.get("description", "") or ""
    if spec.get("diff"):
        c = Change.from_diff(spec["diff"], spec.get("repo"), spec.get("id"), desc)
        if spec.get("context_dir"):
            c.context_dir = Path(spec["context_dir"])
        return c
    if spec.get("repo") and spec.get("base") and spec.get("head"):
        return Change.from_git(spec["repo"], spec["base"], spec["head"], spec.get("id"), desc)
    if spec.get("diff_text") is not None:
        return Change.from_text(spec["diff_text"], spec.get("id", "change"), desc)
    raise ValueError("change needs 'diff', 'diff_text', or 'repo' + 'base' + 'head'")


def assess_with_meta(change: dict, model: str = "none", settings: Settings | None = None) -> tuple[dict, dict]:
    return assess_change(change_from_spec(change), model, settings)


def assess(change: dict, model: str = "none", settings: Settings | None = None) -> dict:
    return assess_with_meta(change, model, settings)[0]
