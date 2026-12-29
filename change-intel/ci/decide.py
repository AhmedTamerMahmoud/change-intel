"""decide: which of the client's own security jobs run on this pull request, and whether a human must approve.

    python ci/decide.py --catalogue CLIENT_CATALOGUE --assessment assessment.json
                        [--out decision.json] [--summary decision.md] [--github-output "$GITHUB_OUTPUT"]

Reads the client catalogue (ci/client_catalogue.py, from the base branch) and the engine's assessment
(`change-intel assess`). Writes decision.json and, for GitHub Actions, the outputs

    run     JSON list of catalogue ids to run, e.g. ["gitleaks","semgrep","snyk"]
            (a job's condition: contains(needs.decide.outputs.run, '"snyk"'))
    review  true / false: the human-review job must approve
    risk    the effective risk level

**Selection (accuracy-plan step 14, enforced since 14.4: team decision 13 Dec 2026, release v0.3.1).** In mode
`enforce` (the catalogue's `settings.selection`, the default) `run` is the baseline plus the jobs the selection rule
(`choose`, measured in step 14.2: benchmark/replay_step14.py; 14.3 on real history) picks; the other jobs are
skipped by their workflow condition. Fail safe: with no usable assessment, or any problem, every job runs; an optional
job with no categories, triggers or profile (nothing the rule could choose it by) always runs. In mode `advisory`
every job runs and `would_run` only reports the choice. The gate (ci/client_gate.py) re-derives this decision itself
and never trusts these outputs; a full scan of the default branch (ci/client_nightly.py) runs every job each night.

**Shadow mode (step 22.4):** when ci/shadow.py left a `shadow.json` next to the assessment, decision.json and the summary
also say which chosen jobs could not have found anything new. It never changes `review` or `risk`. With `settings.contracts = "choose"` (step 22.5, the default; `"show"` turns it off) such a job is not chosen,
but only an optional job that counts new findings only: old findings would still fail a job that counts them all. The gate
re-derives the same skips from the fingerprinted shadow.json, so a missing or replaced file makes it expect the job.

Exit 0 when the decision is sound, 1 when the catalogue or the assessment has problems (the outputs are still
written, failing safe: every job runs and review is required; the gate then fails because decide failed).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import (category_names, effective_risk, load_assessment, risk_rank, safe_console,  # noqa: E402
                       unconfirmed_names, write_github_output)
from client_catalogue import ClientCatalogue, load  # noqa: E402
from render_comment import esc  # noqa: E402
import earlier_review  # noqa: E402
import shadow  # noqa: E402

MODES = ("enforce", "advisory")


@dataclass
class Decision:
    mode: str
    run: list[str]
    baseline: list[str]
    risk: str
    review_required: bool
    review_reasons: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    would_run: dict[str, str] = field(default_factory=dict)   # selection rule's choice: job id -> reason
    schema: int = 1
    shadow: dict[str, dict] = field(default_factory=dict)     # ci/shadow.py's answers for the jobs the rule chose
    skipped: dict[str, str] = field(default_factory=dict)     # chosen, but left out by settings.contracts = "choose": why


ENGINE_PICKS = ("model:", "safety net:")    # tests.added entries the model or a guard net chose, not a rule match


def choose(cat: ClientCatalogue, assessment: dict | None, stands_in_for: dict[str, set[str]] | None = None
           ) -> dict[str, str]:
    """The jobs the selection rule picks (plan step 14; enforced only from 14.4), with one reason each. The same rule
    as our own catalogue (guard.py / ci_common.select_tests): baseline ∪ jobs whose triggers match the change facts
    ∪ jobs whose categories meet the assessed categories or unconfirmed areas at risk >= min_risk ∪ jobs standing in
    for a test the model (or a guard safety net) picked. `stands_in_for`: job id -> our test ids (from its profile)."""
    a = assessment if isinstance(assessment, dict) else {}
    out = {b: "baseline" for b in cat.baseline if b in cat.jobs}
    if not a:
        return {j: out.get(j, "no assessment: every job") for j in cat.jobs}
    risk = effective_risk(a)
    cats, unconfirmed = set(category_names(a)), set(unconfirmed_names(a))
    facts = a.get("facts") if isinstance(a.get("facts"), dict) else {}
    flags = {f for f in facts.get("flags") or [] if isinstance(f, str)}
    for jid, job in cat.jobs.items():
        if jid in out:
            continue
        hit = [f for f in job.triggers if f in flags]
        if hit:
            out[jid] = "trigger: " + ", ".join(hit)
        elif risk_rank(risk) > 0 and risk_rank(job.min_risk) <= risk_rank(risk):
            firm = [c for c in job.categories if c in cats]
            soft = [c for c in job.categories if c in unconfirmed]
            if firm:
                out[jid] = f"policy: {', '.join(firm)} at risk {risk}"
            elif soft:
                out[jid] = f"precaution: {', '.join(soft)} (unconfirmed) at risk {risk}"
    picks = []
    tests = a.get("tests") if isinstance(a.get("tests"), dict) else {}
    for t in tests.get("added") or []:
        if isinstance(t, dict) and isinstance(t.get("id"), str) and str(t.get("reason", "")).startswith(ENGINE_PICKS):
            picks.append(t["id"])
    for jid in cat.jobs:
        if jid not in out:
            hit = [t for t in picks if t in (stands_in_for or {}).get(jid, set())]
            if hit:
                out[jid] = "engine pick: " + ", ".join(hit)
    return {j: out[j] for j in cat.jobs if j in out}


def stands_in_for(cat: ClientCatalogue) -> dict[str, set[str]]:
    """job id -> the tests of our catalogue its profile stands in for (empty without a profile)."""
    import tool_profiles
    profiles, _ = tool_profiles.load()
    return {jid: set(profiles[j.profile].stands_in_for) if j.profile in profiles else set()
            for jid, j in cat.jobs.items()}


def selectable(cat: ClientCatalogue, sif: dict[str, set[str]]) -> set[str]:
    """Optional jobs the rule can choose: with categories, triggers or a profile that stands in for our tests."""
    return {j for j in cat.optional if cat.jobs[j].categories or cat.jobs[j].triggers or sif.get(j)}


def decide(cat: ClientCatalogue, assessment: dict | None, assessment_problems: list[str],
           mode: str | None = None, answers: dict[str, dict] | None = None,
           earlier: list[str] | None = None) -> Decision:
    """The jobs to run (plan step 14): enforce mode (the catalogue's default) runs the baseline and the chosen jobs,
    advisory mode every job. Every job runs on any problem. `mode` overrides the catalogue (a pipeline that runs every
    job passes "advisory"). Review is required when the assessment asks for it, when its risk is at or above the client's
    review_risk, or when anything is wrong (fail safe). `answers`: ci/shadow.py's, from a file the caller trusts.
    `earlier`: review reasons of ci/earlier_review.py (plan step 23.3: an earlier run of the pull request required
    review); they only add a review, never a job, and change no risk."""
    mode = mode if mode in MODES else (cat.selection if cat.selection in MODES else "advisory")
    problems = [f"catalogue: {e}" for e in cat.errors] + [f"assessment: {p}" for p in assessment_problems]
    a = assessment if isinstance(assessment, dict) else {}
    risk = effective_risk(a) if a else "critical"
    reasons: list[str] = []
    if problems:
        reasons.append("the catalogue or the assessment has problems")
    if a.get("human_review") is True:
        reasons.append("the assessment requires human review")
    if risk_rank(risk) >= risk_rank(cat.review_risk):
        reasons.append(f"risk {risk} is at or above the review level {cat.review_risk}")
    facts = a.get("facts") if isinstance(a.get("facts"), dict) else {}
    if "policy.changed" in (facts.get("flags") or []):
        where = ", ".join(str(p) for p in ((facts.get("files") or {}).get("policy") or [])[:5]) or "a policy file"
        reasons.append(f"the pull request changes the pipeline's own policy ({where}): an owner must approve")
    mp = a.get("manual_pentest")
    if cat.pentest == "require_signoff" and isinstance(mp, dict) and mp.get("level") == "required":
        reasons.append("a manual penetration test is required: a pentester signs off in the review step")
    reasons += [str(r) for r in (earlier or [])]
    every = [b for b in cat.baseline if b in cat.jobs] + [j for j in cat.jobs if j not in cat.baseline]
    if problems or not a:
        would = {j: "problems: every job" if problems else "no assessment: every job" for j in every}
    else:
        sif = stands_in_for(cat)
        would = choose(cat, a, sif)
        for j in cat.optional:
            if j not in would and j not in selectable(cat, sif):
                would[j] = "always: no categories, triggers or profile to choose it by"
    asked = {j: s for j, s in (answers or {}).items() if j in would and j in cat.optional}
    skipped: dict[str, str] = {}
    if cat.contracts == "choose" and mode == "enforce" and a and not problems:
        for j, s in asked.items():
            if s.get("would") == "skip" and cat.counts_new_only(cat.jobs[j]):
                skipped[j] = "; ".join(s["reasons"])
                del would[j]
            elif s.get("would") == "run":            # why this change, not just this kind of file
                would[j] += "; " + "; ".join(s["reasons"])
    run = every if mode == "advisory" else [j for j in every if j in would]
    return Decision(mode, run, list(cat.baseline), risk, bool(reasons), reasons, problems, would, shadow=asked,
                    skipped=skipped)


def render(d: Decision, cat: ClientCatalogue) -> str:
    advisory = d.mode == "advisory"
    note = ("every security job runs; the last column is what the selection rule would choose" if advisory
            else "only the chosen security jobs run; the baseline always does")
    lines = ["## Change-intel decision", "",
             f"Risk **{d.risk}** · human review **{'required' if d.review_required else 'not required'}** · "
             f"mode **{d.mode}** ({note})", "",
             f"| Job | Kind | {'Would the selection rule run it?' if advisory else 'Runs?'} |", "|---|---|---|"]
    for jid in [b for b in cat.baseline if b in cat.jobs] + [j for j in cat.jobs if j not in cat.baseline]:
        why = d.would_run.get(jid)
        if advisory:
            cell = "yes: " + why if why else "no (runs anyway: advisory mode)"
        else:
            cell = "yes: " + (esc(why, 300) if jid in d.shadow else why) if jid in d.run else \
                f"not chosen: this change cannot make it report anything new ({esc(d.skipped[jid], 200)})" if jid in d.skipped else \
                "skipped: not chosen for this change"
        lines.append(f"| `{cat.jobs[jid].job}` | {'baseline' if jid in d.baseline else 'optional'} | {cell} |")
    lines.append("")
    lines += [f"- review: {r}" for r in d.review_reasons]
    lines += [f"- ❌ {p}" for p in d.problems]
    if d.shadow:
        lines += ["", ("" if cat.contracts == "choose" and not advisory else "Trial (nothing is skipped because of it): ")
                  + "Could this change make the job report something new?", ""]
        for jid, s in d.shadow.items():
            lines.append(f"- `{cat.jobs[jid].job}`: would {s['would']}, because {esc('; '.join(s['reasons']), 300)}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Decide which client security jobs run")
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--out")
    ap.add_argument("--summary")
    ap.add_argument("--github-output")
    ap.add_argument("--advisory", action="store_true",
                    help="every job runs whatever settings.selection says (a pipeline that cannot skip jobs)")
    args = ap.parse_args(argv)

    cat = load(args.catalogue)
    assessment, a_problems = load_assessment(args.assessment)
    d = decide(cat, assessment, a_problems, "advisory" if args.advisory else None, shadow.read(args.assessment),
               earlier_review.read(args.assessment))
    text = render(d, cat)
    print(text)
    if args.out:
        Path(args.out).write_text(json.dumps(asdict(d), indent=2) + "\n", encoding="utf-8")
    if args.summary:
        Path(args.summary).write_text(text, encoding="utf-8")
    write_github_output({"run": json.dumps(d.run, separators=(",", ":")),
                         "review": "true" if d.review_required else "false",
                         "risk": d.risk}, args.github_output)
    return 1 if d.problems else 0


if __name__ == "__main__":
    sys.exit(main())
