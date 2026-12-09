"""decide: which of the client's own security jobs run on this pull request, and whether a human must approve.

    python ci/decide.py --catalogue CLIENT_CATALOGUE --assessment assessment.json
                        [--out decision.json] [--summary decision.md] [--github-output "$GITHUB_OUTPUT"]

Reads the client catalogue (ci/client_catalogue.py, from the base branch) and the engine's assessment
(`change-intel assess`). Writes decision.json and, for GitHub Actions, the outputs

    run     JSON list of catalogue ids to run, e.g. ["gitleaks","semgrep","snyk"]
            (a job's condition: contains(needs.decide.outputs.run, '"snyk"'))
    review  true / false: the human-review job must approve
    risk    the effective risk level

**Advisory mode only.** Choosing among the client's jobs is accuracy-plan step 14 and may not be enforced before
14.4, so every job in the catalogue runs; the decision reports the risk, the review requirement and, as `would_run`,
the jobs the selection rule (`choose`) would have run (measured in step 14.2: benchmark/replay_step14.py). The gate
(ci/client_gate.py) re-derives this decision itself and never trusts these outputs.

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

MODE = "advisory"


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


def decide(cat: ClientCatalogue, assessment: dict | None, assessment_problems: list[str]) -> Decision:
    """Every catalogue job runs (advisory mode, plan step 14). Review is required when the assessment asks for it,
    when its risk is at or above the client's review_risk, or when anything is wrong (fail safe)."""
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
    mp = a.get("manual_pentest")
    if cat.pentest == "require_signoff" and isinstance(mp, dict) and mp.get("level") == "required":
        reasons.append("a manual penetration test is required: a pentester signs off in the review step")
    run = [b for b in cat.baseline if b in cat.jobs] + [j for j in cat.jobs if j not in cat.baseline]
    would = choose(cat, a, stands_in_for(cat)) if not problems else {j: "problems: every job" for j in run}
    return Decision(MODE, run, list(cat.baseline), risk, bool(reasons), reasons, problems, would)


def render(d: Decision, cat: ClientCatalogue) -> str:
    lines = ["## Change-intel decision", "",
             f"Risk **{d.risk}** · human review **{'required' if d.review_required else 'not required'}** · "
             f"mode **{d.mode}** (every security job runs; choosing among them is not switched on)", "",
             "| Job | Kind | Would the selection rule run it? |", "|---|---|---|"]
    for jid in d.run:
        why = d.would_run.get(jid)
        lines.append(f"| `{cat.jobs[jid].job if jid in cat.jobs else jid}` | "
                     f"{'baseline' if jid in d.baseline else 'optional'} | "
                     f"{'yes: ' + why if why else 'no (runs anyway: advisory mode)'} |")
    lines.append("")
    lines += [f"- review: {r}" for r in d.review_reasons]
    lines += [f"- ❌ {p}" for p in d.problems]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Decide which client security jobs run (advisory mode)")
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--out")
    ap.add_argument("--summary")
    ap.add_argument("--github-output")
    args = ap.parse_args(argv)

    cat = load(args.catalogue)
    assessment, a_problems = load_assessment(args.assessment)
    d = decide(cat, assessment, a_problems)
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
