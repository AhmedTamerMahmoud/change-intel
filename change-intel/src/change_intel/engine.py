"""Glue: change -> signals -> (model) -> guard -> assessment.json."""

from __future__ import annotations

import time

from . import ensemble
from .agent import assess_with_model
from .change import Change
from .config import Settings, load_settings
from .facts import extract as extract_facts
from .guard import finalize
from .llm import LLMError, Provider, provider_for
from .policy import load_catalogue
from .signals import collect


def assess_change(change: Change, model: str = "none", settings: Settings | None = None,
                  provider: Provider | None = None) -> tuple[dict, dict]:
    """Assess one change. Returns (assessment, meta). Never raises for model problems: a failed model
    run falls back to the rules-only result with human_review = true and the error recorded."""
    s = settings or load_settings()
    t0 = time.monotonic()
    catalogue = load_catalogue(s.policy_file)
    signals, notes = collect(change, s.rules_dir, s.semgrep)
    facts = extract_facts(change)
    errors = list(notes)
    if catalogue.source.startswith("built-in"):
        errors.append(f"test catalogue not found ({s.policy_file}); using the default baseline")

    meta: dict = {"usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}, "model": model,
                  "files": len(change.files), "signals": len(signals)}
    verdict = None
    providers: list[Provider] = [provider] if provider is not None else []
    if provider is None and model not in ("", "none"):
        for name in ensemble.split(model):        # 'a+b': two models together (plan step 9)
            try:
                providers.append(provider_for(name, s.ollama, s.anthropic, s.openrouter))
            except LLMError as exc:
                errors.append(str(exc))
    providers = [p for p in providers if p is not None]
    if providers:
        def run_one(p: Provider):
            try:
                return assess_with_model(p, change, signals, catalogue, s.agent, facts)
            except Exception as exc:  # any provider/agent bug: rules-only result + human review, never a crash
                return None, [f"model run failed: {type(exc).__name__}: {str(exc)[:200]}"], \
                    {"usage": {"input_tokens": 0, "output_tokens": 0}}
        results = ensemble.run_parallel([lambda p=p: run_one(p) for p in providers])
        many = len(providers) > 1
        usage: dict = {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
        for p, (_v, model_errors, m) in zip(providers, results):
            errors += [f"{p.name}: {e}" for e in model_errors] if many else model_errors
            u = m["usage"]
            cost = p.cost(u) if hasattr(p, "cost") else 0.0
            if not many:
                usage = {**u, "cost_usd": cost}
                meta.update({k: v for k, v in m.items() if k != "usage"})
                continue
            for k in ("input_tokens", "output_tokens"):
                usage[k] += u.get(k, 0) or 0
            usage["cost_usd"] = round(usage["cost_usd"] + (cost if isinstance(cost, (int, float)) else 0.0), 6)
        if many:
            meta["model_seconds"] = max(m.get("model_seconds", 0) for _v, _e, m in results)
            meta["models"] = [{"model": p.name, "verdict": v} for p, (v, _e, _m) in zip(providers, results)]
        meta["usage"] = usage
        # one model failing in a pair is not a fallback: its error is recorded and the other's verdict stands
        verdict = ensemble.merge_verdicts([v for v, _e, _m in results])
    model_name = "+".join(p.name for p in providers) if providers else (model if model not in ("",) else "none")
    assessment, guard_notes = finalize(change.id, signals, catalogue, model_name, verdict, errors,
                                       files_changed=len(change.files), facts=facts,
                                       min_model_confidence=s.agent.min_model_category_confidence)
    meta["guard"] = guard_notes
    meta["model_verdict"] = verdict
    meta["seconds"] = round(time.monotonic() - t0, 2)
    return assessment, meta


def change_from_spec(spec: dict) -> Change:
    """Benchmark/library input: {"diff": path} or {"repo", "base", "head"}, plus optional "id", "description"."""
    desc = spec.get("description", "") or ""
    if spec.get("diff"):
        return Change.from_diff(spec["diff"], spec.get("repo"), spec.get("id"), desc)
    if spec.get("repo") and spec.get("base") and spec.get("head"):
        return Change.from_git(spec["repo"], spec["base"], spec["head"], spec.get("id"), desc)
    if spec.get("diff_text") is not None:
        return Change.from_text(spec["diff_text"], spec.get("id", "change"), desc)
    raise ValueError("change needs 'diff', 'diff_text', or 'repo' + 'base' + 'head'")


def assess_with_meta(change: dict, model: str = "none", settings: Settings | None = None) -> tuple[dict, dict]:
    return assess_change(change_from_spec(change), model, settings)


def assess(change: dict, model: str = "none", settings: Settings | None = None) -> dict:
    return assess_with_meta(change, model, settings)[0]
