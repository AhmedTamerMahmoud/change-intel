"""The pull request comment for a client pipeline: one comment, updated in place, that says what change-intel decided.

    python ci/client_comment.py --catalogue CLIENT_CATALOGUE --assessment assessment.json --needs-json "$NEEDS"
                                [--results DIR] [--diff changes.diff] [--check JOB=PATH ...]
                                [--require-fingerprints] [--gate-job gate] [--run-url URL]
                                [--review-environment security-review] [--out comment.md]

Without this the client pipeline writes only job summaries, which nobody sees unless they open the Actions run. The
comment shows, from the same files the gate reads:

    risk, human review and why, what the change does to security (the assessment's explanation and evidence)
    the client's jobs: which run and why, and which were skipped (plan step 14.4; advisory mode: which the rule would run)
    change-intel's merge check and dependency check (their reports, rendered as in our own pipeline)
    once the gate job is in `needs`: the gate's table and its result

Two moments in ci/github/client-pipeline-example.yml: `change-intel-comment` right after decide and the two checks (the gate may
wait hours for a reviewer, the comment should not), and `change-intel-comment-final` after the gate, which updates it.

It decides nothing: the gate (ci/client_gate.py) stays the only required check and re-derives everything itself.
Files are trusted exactly as the gate trusts them (client_gate.check_handover, file_untrusted): a file a job of the run
may have replaced is never shown, the comment says so instead. Everything that came from the change, the model or a
report is escaped (render_comment.esc): no HTML, links, images, @mentions or #references. Exit 0 always when the
comment was written (a comment is not a check); 2 on bad arguments.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import load_assessment, safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load  # noqa: E402
from client_gate import check_handover, evaluate, file_untrusted, read_checks, trusted_answers  # noqa: E402
from client_results import load_changed_lines  # noqa: E402
from decide import decide  # noqa: E402
import plain_words as plain  # noqa: E402
from render_comment import _CONTROL, MAX_CHARS, RISK_ICON, esc  # noqa: E402

MARKER = "<!-- change-intel:client-pr-comment -->"
CHECK_KINDS = {"merge.json": "merge", "dependencies.json": "deps"}


def code(s: str) -> str:
    """Catalogue ids and job names are the client's, from the base branch; still printed only in the id shape."""
    return f"`{s}`" if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", s or "") else esc(s, 100)


def job_state(needs: dict, job: str) -> str:
    j = needs.get(job)
    return str(j.get("result", "missing")) if isinstance(j, dict) else "missing"


def _merge_section(pairs: list[dict], review: bool, reasons: list[str], full: list[str]) -> list[str]:
    n = len(pairs) - 1
    against = "the main branch as it is now" + (f" and {n} other open pull request{'s' if n > 1 else ''}" if n > 0 else "")
    failed = [p for p in pairs if p["error"]]
    clash = [p for p in pairs if not p["error"] and p["report"].get("clean_merge") is False]
    found = [p for p in pairs if not p["error"] and p["report"]["findings"]]
    out = ["### Merge check", ""]
    if review:
        out += ["⚠️ **Merged together, these changes can break in a way git does not show.** Run the full tests on the merged "
                "result before merging."] + [f"- {say(plain.merge_reason(r), 300)}" for r in reasons]
    elif found:
        out.append("ℹ️ Something to know before merging; it does not need a review.")
    elif not failed:
        out.append(f"✅ No hidden conflict with {against}.")
    if failed:
        out += ["", f"⚠️ {len(failed)} of {len(pairs)} comparisons could not be made, so this result is not complete."]
    if clash:
        out += ["", f"It edits the same lines as {', '.join(esc(plain.side(p['label']), 60) for p in clash[:5])}: whoever merges second has to "
                "resolve that in git."]
    return [*out, "", *fold("What was compared", full)]


def _deps_section(rep: dict | None, review: bool, reasons: list[str], error, full: list[str]) -> list[str]:
    import run_deps
    out = ["### Dependencies", ""]
    if review:
        out += ["⚠️ **A package needs attention:**"] + [f"- {say(plain.dependency_reason(r), 300)}" for r in reasons]
    elif why := run_deps.failure(rep, error):
        out.append(f"⚠️ The dependency check did not complete: {esc(why, 300)}.")
    else:
        known = len(rep.get("packages") or [])
        out.append("✅ This change brings in no package with a known vulnerability that your code uses."
                   + (f" {known} package{'s' if known > 1 else ''} in the project {'have' if known > 1 else 'has'} known advisories; "
                      "see the list." if known else ""))
    return [*out, "", *fold("All packages checked", full)]


def render_check(job: str, path: Path, needs: dict, require: bool) -> list[str]:
    """One change-intel check as the PR sees it, rendered from its fingerprinted JSON report (never from section.md,
    which has no fingerprint)."""
    kind = CHECK_KINDS.get(path.name)
    title = "Merge check" if kind == "merge" else "Dependencies" if kind == "deps" else f"Check {code(job)}"
    state = job_state(needs, job)
    if state == "skipped" or state == "missing":
        return []
    if state != "success":
        return [f"### {title}", "", f"The job {code(job)} did not finish ({esc(state, 20)}): the gate fails.", ""]
    if why := file_untrusted(job, path.name, needs, path, require):
        return [f"### {title}", "", f"Report not shown: {esc(why, 300)}.", ""]
    try:
        r = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        r = None
    if not isinstance(r, dict) or not isinstance(r.get("review_required"), bool):
        return [f"### {title}", "", "No readable report: the gate fails.", ""]
    reasons = [str(x) for x in r.get("reasons") or []][:10]
    try:
        if kind == "merge" and isinstance(r.get("pairs"), list):
            import run_merge
            return _merge_section(r["pairs"], r["review_required"], reasons,
                                  run_merge.render(r["pairs"], r["review_required"], reasons, conclusion=False).splitlines()[2:])
        if kind == "deps":
            import run_deps
            rep = r.get("report") if isinstance(r.get("report"), dict) else None
            return _deps_section(rep, r["review_required"], reasons, r.get("error"),
                                 run_deps.render(rep, r["review_required"], reasons, r.get("error"), conclusion=False).splitlines()[2:])
    except (KeyError, TypeError, AttributeError, ValueError):
        pass                                    # an odd report: fall back to the review line alone
    out = [f"### {title}", "", "Review required." if r["review_required"] else "Nothing that needs review."]
    out += [f"- {esc(x, 300)}" for x in reasons]
    return out + [""]


def render_shadow(cat: ClientCatalogue, d, rows: list[tuple] | None, changed) -> list[str]:
    """Plan steps 22.4 / 22.5: for each job that runs and has a tool contract, whether it could find something new, and once
    it has finished, whether that was right. Titled a trial when the answer is information only."""
    shown = {j: a for j, a in d.shadow.items() if j in d.run}
    if not shown:
        return []
    used = cat.contracts == "choose" and d.mode == "enforce"
    note = "An optional job that could not, and that counts only new findings, is not chosen (table above)." if used else \
        "Nothing is skipped because of this answer yet, and the gate does not use it."
    out = ["**What the chosen jobs could find**" if used else "**Job selection trial**", "", "Could this change make the job report something new? " + note, "", "| Job | Answer | Why | What the job found |", "|---|---|---|---|"]
    by_id = {r[0]: r for r in rows or []}
    for jid, a in shown.items():
        row, job = by_id.get(jid), cat.jobs[jid]
        if row is None:
            found = "⏳"
        elif not isinstance(row[4], int) or row[3] == "error":
            found = f"not known ({esc(row[3], 40)})"
        elif not (cat.counts_new_only(job) and changed is not None):
            found = f"{row[4]} (old and new are not told apart)" if row[4] else "nothing"
        elif row[4] and a["would"] == "skip":
            found = f"⚠️ **{row[4]} new: a miss**, skipping would have been wrong"
        else:
            found = f"{row[4]} new" if row[4] else "nothing new"
        out.append(f"| {code(job.job)} | {'⏭️ would skip' if a['would'] == 'skip' else '▶️ would run'} | "
                   f"{esc('; '.join(a['reasons']), 300)} | {found} |")
    return out + [""]


PENTEST_TITLE = {"required": "🎯 **Yes, a security tester should try to break this.**",
                 "consider": "🔍 **Worth a look by a security tester, if one is available.**"}
PENTEST_TRIES = 5


def fold(title: str, body: list[str]) -> list[str]:
    """Detail that is there for whoever wants it, out of the way for everyone else. `title` is ours, never untrusted."""
    return [f"<details><summary>{title}</summary>", "", *body, "", "</details>", ""] if body else []


def _pentest_plan(plan: dict) -> list[str]:
    """What the model wrote for one place, already checked against the code (plan step 26.7)."""
    out = [f"**The attacker:** {say(plan.get('attacker'), 300)}", ""]
    if plan.get("check"):
        out += [f"**What stands in the way:** {say(plan['check'], 300)}", ""]
    for i, t in enumerate([t for t in plan.get("tries") or [] if isinstance(t, dict)][:PENTEST_TRIES], 1):
        out += [f"{i}. {say(t.get('do'), 300)}", f"   - A hole: {say(t.get('hole'), 240)}", f"   - Safe: {say(t.get('safe'), 240)}"]
    return [*out, ""]


def render_pentest(mp) -> list[str]:
    """The "Manual penetration test" section (plan step 17.2): advice only, from the assessment. One entry per place in the
    code, however many rules point at it."""
    if not isinstance(mp, dict) or mp.get("level") not in PENTEST_TITLE:
        return []
    out = ["### Manual penetration test", "", PENTEST_TITLE[mp["level"]] + " Scanners cannot judge these parts:", ""]
    whys = [say(r.get("why"), 300) for r in (mp.get("reasons") or [])[:6] if isinstance(r, dict)]
    out += [f"- {w}" for w in whys if w] + [""]
    places: dict[tuple, dict] = {}
    for h in [h for h in mp.get("hotspots") or [] if isinstance(h, dict)][:8]:
        at = places.setdefault((h.get("file"), h.get("function")), {"lines": [], "tries": [], "plan": None})
        if isinstance(h.get("plan"), dict) and h["plan"].get("tries"):
            at["plan"] = at["plan"] or h["plan"]
        if h.get("lines") and h["lines"] not in at["lines"]:
            at["lines"].append(h["lines"])
        at["tries"] += [t for t in (h.get("what_to_try") or [])[:4] if isinstance(t, str) and t not in at["tries"]]
    for (file, fn), at in places.items():
        lines = "" if not at["lines"] else ":" + ", ".join(esc(x, 20) for x in at["lines"][:4])
        out += [f"**{'In ' + code(fn) if fn else 'In this file'}** <sub>({esc(file, 120)}{lines})</sub>"
                + (", try:" if at["tries"] and not at["plan"] else ""), ""]
        tries = [f"- {say(plain.cap(t), 300)}" for t in at["tries"]]
        if at["plan"]:
            out += _pentest_plan(at["plan"]) + fold("General ideas for this kind of code", tries)
            continue
        out += tries[:PENTEST_TRIES] + ([""] if tries else [])
        rest = tries[PENTEST_TRIES:]
        out += fold(f"{len(rest)} more idea{'s' if len(rest) != 1 else ''}", rest)
    return [*out, "<sub>Advice for the pentest team, for your own test environment. It does not block the merge.</sub>", ""]


QA_VERDICT = {"required": "🧪 **Yes, have someone test this by hand before it is merged.**",
              "consider": "🔍 **Worth a quick test by hand.**",
              "none": "✅ **No manual test needed.**"}
QA_JOURNEYS = 3
QA_SCENARIOS = 3
QA_STEPS = 6
_CODE_SPAN = re.compile(r"`([^`]{1,100})`")


def say(text, limit: int) -> str:
    """Escaped prose that keeps short pieces of code as code (nothing inside backticks is markup, and a piece
    cannot hold a backtick)."""
    t = re.sub(r"\s+", " ", _CONTROL.sub("", str(text or ""))).strip()
    if len(t) > limit:
        t = t[: limit - 1].rstrip() + "…"
    out, at = [], 0
    for m in _CODE_SPAN.finditer(t):
        out += [esc(t[at:m.start()], limit) if t[at:m.start()].strip() else "", f"`{m[1].strip()}`" if m[1].strip() else ""]
        # esc() trims: give back the spaces around the code
        if at < m.start() and t[m.start() - 1] == " " and out[-2]:
            out[-2] += " "
        if out[-2] and at and t[at] == " ":
            out[-2] = " " + out[-2]
        at = m.end()
    tail = t[at:]
    return "".join(out) + ((" " if at and tail[:1] == " " and tail.strip() else "") + esc(tail, limit) if tail.strip() else "")


def _at(e: dict) -> str:
    """file:line of one piece of evidence; a one-line range is one line."""
    m = re.fullmatch(r"(\d+)-(\d+)", str(e.get("lines") or ""))
    lines = m[1] if m and m[1] == m[2] else e.get("lines")
    return esc(e.get("file", ""), 120) + (f":{esc(lines, 20)}" if lines else "")


def _qa_where(h: dict) -> str:
    return esc(h.get("file", ""), 120) + (f":{esc(h.get('lines'), 20)}" if h.get("lines") else "") + \
        (f" ({code(h['function'])})" if h.get("function") else "")


def _qa_steps(plan: dict) -> list[str]:
    out = []
    setup = [say(x, 200) for x in plan.get("setup") or [] if x]
    if setup:
        out += ["You need:"] + [f"- {x}" for x in setup] + [""]
    for i, st in enumerate([x for x in plan.get("steps") or [] if isinstance(x, dict)][:QA_STEPS], 1):
        out.append(f"{i}. {say(st.get('do'), 300)}")
        out.append(f"   - You should see: {say(st.get('expect'), 300)}")
        if st.get("broken_if"):
            out.append(f"   - It is broken if: {say(st['broken_if'], 240)}")
    recheck = [say(x, 200) for x in plan.get("recheck") or [] if x]
    if recheck:
        out += ["", "Worth a second look nearby:"] + [f"- {x}" for x in recheck]
    return [*out, ""]


def _qa_spot(h: dict) -> list[str]:
    return [f"**{say(h.get('journey') or 'The changed code', 120)}**: {say(h.get('why'), 300)}", "",
            f"<sub>Code: {_qa_where(h)}</sub>", "", *_qa_steps(h["plan"])]


def render_manual_qa(mq) -> list[str]:
    """The "Manual QA" section (plan steps 19.4 and 25.3), written for the person who tests: the verdict, what changed,
    who feels it, how to test it. Advice only. Without the model's story only the rules' findings are shown, and a `none`
    without a reason shows nothing."""
    if not isinstance(mq, dict) or mq.get("level") not in QA_VERDICT:
        return []
    level = mq["level"]
    story = mq.get("story") if isinstance(mq.get("story"), dict) else {}
    why = say(story.get("why"), 400)
    if level == "none" and not story:
        return []
    if story.get("not_agreed"):
        seen = say(story.get("why") or story.get("consequence"), 400)
        out = ["### Manual QA", "", "✅ **Probably no manual test needed.**" +
               (f" One of the AI reviews would still take a quick look: {seen}" if seen else ""), ""]
        look = story.get("look")
        if isinstance(look, dict) and isinstance(look.get("plan"), dict) and look["plan"].get("steps"):
            out += ["<details><summary>If you have a few minutes, this is how it would test it</summary>", "",
                    *_qa_spot(look), "</details>", ""]
        return out
    if level == "none" and not why:
        why = "The AI reviews read the change and did not ask for a test."
    out = ["### Manual QA", "", f"{QA_VERDICT[level]} {why}".rstrip(), ""]
    if level == "none":
        return out
    if story.get("after"):
        before = say(story.get("before"), 500)
        out += ["**What changed**", ""] + ([f"- Before: {before}"] if before else []) + \
               [f"- Now: {say(story['after'], 500)}", ""]
    rows = [x for x in story.get("affected") or [] if isinstance(x, dict) and x.get("effect")]
    if rows:
        out += ["**Who will notice**", ""]
        for x in rows[:3]:
            who = ", ".join(y for y in (say(x.get("who"), 80), say(x.get("workflow"), 160)) if y)
            out.append(f"- {who + ': ' if who else ''}{say(x['effect'], 300)} "
                       f"<sub>({esc(x.get('file', ''), 120)}:{esc(x.get('line'), 10)})</sub>")
        out.append("")
    elif story.get("consequence"):
        out += [say(story["consequence"], 400), ""]
    if story.get("sees_no_need"):
        out += ["Reading the change, the AI saw nothing a user would notice. A fixed rule still asks for a look, for the reason "
                "below.", ""]
    spots = [h for h in mq.get("hotspots") or [] if isinstance(h, dict)]
    planned = [h for h in spots if isinstance(h.get("plan"), dict) and h["plan"].get("steps")]
    other = [h for h in spots if h not in planned]
    if spots:
        out += ["**How to test it**" if planned or any(h.get("what_to_test") for h in spots) else "**Where to look**", ""]
    for h in planned[:QA_JOURNEYS]:
        out += _qa_spot(h)
    if planned and other:           # exact steps are there: a rule's general advice would only bury them
        out += ["<sub>Also changed, worth opening once: " + ", ".join(_qa_where(h) for h in other[:4]) + "</sub>", ""]
    if not planned:
        groups: dict[str, list[dict]] = {}
        for h in other:             # the same general advice for several files is said once
            groups.setdefault(str(h.get("journey") if h.get("source") == "model" else h.get("rule")), []).append(h)
        for hs in list(groups.values())[:QA_JOURNEYS]:
            out += [f"**{say(hs[0].get('journey') or 'The changed code', 120)}**: {say(hs[0].get('why'), 300)}", "",
                    f"<sub>Code: {', '.join(_qa_where(h) for h in hs[:4])}</sub>", ""]
            scen = [s for s in hs[0].get("what_to_test") or [] if isinstance(s, dict)][:QA_SCENARIOS]
            for i, s in enumerate(scen, 1):
                out += [f"{i}. {say(s.get('scenario'), 300)}", f"   - You should see: {say(s.get('expected'), 300)}"]
            out += [""] if scen else []
        more = len(groups) - QA_JOURNEYS
    else:
        more = len(planned) - QA_JOURNEYS
    if more > 0:
        out += [f"*{more} more in the assessment (`manual_qa`).*", ""]
    asks = [say(q, 300) for q in story.get("questions") or [] if q]
    if asks:
        out += ["**Questions for the author**", ""] + [f"- {q}" for q in asks[:2]] + [""]
    return [*out, "<sub>Advice for whoever tests this. It does not block the merge, and it does not say the change works.</sub>", ""]


def render(cat: ClientCatalogue, assessment, a_problems: list[str], needs: dict, *, results_dir=None, changed=None,
           diff_problem: str = "", checks: list[str] | tuple = (), require: bool = False, gate_job: str = "gate",
           decide_job: str = "decide", review_job: str = "human-review", run_url: str = "",
           review_environment: str = "security-review", shadow_answers: dict[str, dict] | None = None) -> str:
    d = decide(cat, assessment, a_problems, None, shadow_answers)
    a = assessment if isinstance(assessment, dict) else {}
    icon = RISK_ICON.get(d.risk, "⚪")
    gate_state = job_state(needs, gate_job)
    final = gate_state != "missing"

    problems, rows = [], None
    if final and results_dir is not None:
        problems, rows = evaluate(cat, assessment, a_problems, results_dir, needs, changed=changed,
                                  decide_job=decide_job, review_job=review_job, require_fingerprints=require,
                                  checks=list(checks), answers=shadow_answers)
    asked, _, _ = read_checks(list(checks), needs, require)     # the merge or dependency check can ask for a review too
    review = d.review_required or bool(asked)
    # the answer first: how risky, what a person has to do now
    out = [MARKER, f"## {icon} " + ("No security risk seen" if d.risk == "none" else f"{d.risk.capitalize()} risk")
           + (": someone must approve this change before it merges" if review else ""), ""]
    if job_state(needs, decide_job) != "success":
        out += ["> [!WARNING]", f"> The {code(decide_job)} job did not succeed ({esc(job_state(needs, decide_job), 20)})"
                ": every job runs, review is required and the gate fails.", ""]
    if d.problems:
        out += ["> [!WARNING]", "> The assessment or the catalogue has problems, so every job runs and a reviewer must "
                "approve:"] + [f"> - {esc(p, 300)}" for p in d.problems[:10]] + [""]
    if a.get("explanation"):
        out += [say(a.get("explanation"), 2000), ""]

    if final and gate_state == "success":
        out += ["✅ **Passed:** every security check this change needs is green.", ""]
    elif final and gate_state == "failure":
        out += ["❌ **Not ready to merge.**" + (" To fix:" if problems else " Open the gate job's log for the reason."), ""]
        out += [f"- {say(plain.problem(p), 400)}" for p in problems[:20]] + ([""] if problems else [])
    elif final:
        out += [f"⚠️ **The final check did not finish** ({esc(gate_state, 20)}), so this cannot merge yet.", ""]
    else:
        out += ["⏳ **Not ready to merge yet:** waiting for the security checks" + (" and an approval" if review
                else "") + ". This comment updates by itself.", ""]

    if review:
        out += ["### Who must approve", "", f"One reviewer from `{esc(review_environment, 60)}`, not the author, approves the "
                f"{code(review_job)} job."]
        out += [f"- {say(r, 300)}" for r in plain.review_reasons(d.review_reasons)]
        out += [f"- {say(plain.check_reason(r), 300)}" for r in asked[:5]] + [""]

    cats = [c for c in a.get("categories") or [] if isinstance(c, dict)]
    if cats:
        out += ["### What it touches", ""]
        more = []
        for c in cats[:10]:
            name = say(plain.cap(plain.area(c.get("name"))), 60)
            ev = [e for e in (c.get("evidence") or [])[:3] if isinstance(e, dict)]
            shown = [f"{say(e.get('why'), 300)} <sub>({_at(e)})</sub>" if e.get("why") else f"<sub>{_at(e)}</sub>" for e in ev]
            out.append(f"- **{name}**" + (f": {shown[0]}" if shown else ""))
            more += [f"- {name}: {x}" for x in shown[1:]]
        out += [""] + fold("More evidence", more)

    out += render_manual_qa(a.get("manual_qa"))
    out += render_pentest(a.get("manual_pentest"))
    for item in checks:
        job, _, path_s = item.partition("=")
        if job.strip() and path_s:
            out += render_check(job.strip(), Path(path_s), needs, require)

    # how it was decided, for whoever wants to check it
    advisory = d.mode == "advisory"
    ran, left = [j for j in d.run], [j for j in cat.jobs if j not in d.run]
    names = lambda ids: ", ".join(code(cat.jobs[j].job if j in cat.jobs else j) for j in ids)  # noqa: E731
    out += ["### Security checks", "", f"Running: {names(ran) or 'none'}." + (f" Not needed for this change: {names(left)}." if left
            else ""), ""]
    if advisory:
        jobs = ["Mode **advisory**: every job in the catalogue runs; the last column is what the selection rule would choose "
                "once it is switched on.", "", "| Job | Kind | Would the selection rule run it? |", "|---|---|---|"]
    else:            # whatever decide's mode is, never claim that every job runs
        jobs = [f"Mode **{esc(d.mode, 20)}**: the jobs chosen for this change run; baseline jobs always do. Skipped jobs still run "
                "in the nightly full scan.", "", "| Job | Kind | Why |", "|---|---|---|"]
    for jid in d.run:
        why = d.would_run.get(jid)
        said = esc(plain.job_reason(why), 300) if why else ""
        jobs.append(f"| {code(cat.jobs[jid].job if jid in cat.jobs else jid)} | "
                    f"{'baseline' if jid in d.baseline else 'optional'} | "
                    + (f"{'yes: ' + said if why else 'no (runs anyway)'} |" if advisory
                       else f"{said or ('Runs on every change' if jid in d.baseline else '—')} |"))
    if not advisory:
        for jid in left:
            why = f"Not chosen: this change cannot make it report anything new ({esc(d.skipped[jid], 200)})" if jid in d.skipped else \
                "Not chosen: nothing in this change calls for it"
            jobs.append(f"| {code(cat.jobs[jid].job)} | optional | {why} |")
    ast = a.get("ast_rules")
    if isinstance(ast, str) and ast not in ("ran", "off"):
        out += [f"Semgrep's code rules did not run ({esc(ast, 60)}), so only the simpler text rules set the lowest risk allowed.", ""]
    shadow = render_shadow(cat, d, rows, changed)
    if any(": a miss**" in x for x in shadow):
        out += ["⚠️ A job found something new that it was expected not to be able to find: see the list below.", ""]
    out += fold("Why each check runs or not", jobs + ([""] + shadow if shadow else []))
    if rows is not None:
        table = ["| Job | Kind | Status | Findings | OK |", "|---|---|---|---|---|"]
        for _jid, job, kind, status, _f, ok, shown in rows:
            table.append(f"| {code(job)} | {esc(kind, 30)} | {esc(status, 40)} | {esc(shown, 40)} | "
                         f"{'✅' if ok else '❌'} |")
        if changed is None and diff_problem:
            table += ["", f"Every finding counts: the changed lines are unknown ({esc(diff_problem, 200)})."]
        out += fold("Result of every check", table)

    foot = "<sub>Written by change-intel. The final check, `change-intel gate`, verifies everything again by itself."
    if run_url and re.fullmatch(r"https://[A-Za-z0-9._/-]+", run_url):
        foot += f" · [workflow run]({run_url})"
    out.append(foot + "</sub>")
    text = "\n".join(out) + "\n"
    if len(text) > MAX_CHARS:
        text = text[: MAX_CHARS - 200]
        text += "\n\n</details>" * max(0, text.count("<details>") - text.count("</details>"))    # never hide the notice
        text += "\n\n…(truncated; see the workflow run's job summaries)\n"
    return text


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Render the change-intel PR comment for a client pipeline")
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--needs-json", default="{}")
    ap.add_argument("--results", help="the run's artifacts (for the gate's table, once the gate is in --needs-json)")
    ap.add_argument("--diff", default="")
    ap.add_argument("--check", action="append", default=[], metavar="JOB=PATH")
    ap.add_argument("--require-fingerprints", action="store_true")
    ap.add_argument("--decide-job", default="decide")
    ap.add_argument("--review-job", default="human-review")
    ap.add_argument("--gate-job", default="gate")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--review-environment", default="security-review")
    ap.add_argument("--out")
    args = ap.parse_args(argv)

    cat = load(args.catalogue)
    assessment, a_problems = load_assessment(args.assessment)
    try:
        needs = json.loads(args.needs_json or "{}")
    except json.JSONDecodeError:
        needs = {}
    if not isinstance(needs, dict):
        needs = {}
    changed, diff_problem = (None, "no --diff given") if not args.diff else load_changed_lines(args.diff)
    assessment, a_problems, changed, diff_problem, _tampered, _fp = check_handover(
        args.assessment, args.diff, assessment, a_problems, changed, diff_problem, needs, args.decide_job,
        args.require_fingerprints)
    answers = trusted_answers(args.assessment, needs, args.decide_job) if assessment else {}
    text = render(cat, assessment, a_problems, needs, results_dir=args.results, changed=changed,
                  diff_problem=diff_problem, checks=args.check, require=args.require_fingerprints,
                  gate_job=args.gate_job, decide_job=args.decide_job, review_job=args.review_job,
                  run_url=args.run_url, review_environment=args.review_environment, shadow_answers=answers)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
