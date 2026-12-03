"""Plan step 14.2: selection over a client catalogue, replayed on saved dev runs (no engine run, no model call, $0).

    python benchmark/replay_step14.py RESULT.json [RESULT.json ...] [--catalogue benchmark/client_sample_catalogue.toml]
                                      [--out benchmark/results/<name>.json]

For every saved run it applies ci/decide.py `choose` (the rule 14.4 would enforce) to the saved assessment over the
fixed sample client catalogue, and scores the chosen jobs against the case's labels as they are in
benchmark/cases (never relabelled), through the step 14.1 `stands_in_for` map. Definitions (fixed with the
catalogue before any replay, see benchmark/client_sample_catalogue.toml):

  coverable     a required test some catalogue job stands in for
  client recall coverable required tests with a chosen job standing in for them / coverable required tests
  our recall    the same coverable required tests, found in our own saved selection (baseline + tests.added)
  unneeded      chosen optional jobs whose stand-in tests (our baseline tests left out) all lie in not_needed_tests,
                per run; compared with our own not_needed tests selected per run
  guard         client baseline and every triggered job chosen, on every run

Targets: client recall >= our recall - 1 point; client unneeded per case <= ours + 0.2; guard 100%.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parent
sys.path.insert(0, str(ROOT / "ci"))
sys.path.insert(0, str(BENCH))

import client_catalogue  # noqa: E402
import decide  # noqa: E402
from benchlib import load_cases, load_catalogue  # noqa: E402

DEFAULT_CATALOGUE = BENCH / "client_sample_catalogue.toml"


def replay(runs: list[dict], cat, sif: dict[str, set[str]], labels: dict[str, dict], our_baseline: set[str]) -> dict:
    cover: dict[str, set[str]] = {}                       # our test -> catalogue jobs standing in for it
    for jid, tests in sif.items():
        for t in tests:
            cover.setdefault(t, set()).add(jid)
    c_req = c_hit = o_hit = 0
    c_nn = o_nn = nn_runs = 0
    guard_ok = 0
    jobs_chosen = Counter()
    optional_chosen = 0
    misses: Counter = Counter()                           # (case, test) the client selection missed
    our_only: Counter = Counter()
    uncoverable = Counter()
    per_test = {}
    for r in runs:
        lab = labels[r["case_id"]]
        a = r["assessment"] or {}
        chosen = decide.choose(cat, a, sif)
        jobs_chosen.update(list(chosen))
        optional_chosen += sum(1 for j in chosen if j not in cat.baseline)
        ours = set((a.get("tests") or {}).get("baseline") or []) | {
            t["id"] for t in (a.get("tests") or {}).get("added") or [] if isinstance(t, dict)}
        flags = set(((a.get("facts") or {}).get("flags")) or [])
        triggered = {j for j, job in cat.jobs.items() if set(job.triggers) & flags}
        guard_ok += set(cat.baseline) <= set(chosen) and triggered <= set(chosen)
        for t in lab["required_tests"]:
            if t not in cover:
                uncoverable[t] += 1
                continue
            c = bool(cover[t] & set(chosen))
            o = t in ours
            c_req += 1
            c_hit += c
            o_hit += o
            s = per_test.setdefault(t, [0, 0, 0])
            s[0] += 1
            s[1] += c
            s[2] += o
            if not c:
                misses[(r["case_id"], t)] += 1
            if o and not c:
                our_only[t] += 1
        nn = set(lab.get("not_needed_tests") or [])
        nn_runs += 1
        o_nn += len(nn & ours)
        for j in chosen:
            if j in cat.baseline:
                continue
            eligible = sif.get(j, set()) - our_baseline
            if eligible and eligible <= nn:
                c_nn += 1
    n = len(runs)
    pct = lambda a, b: round(100 * a / b, 1) if b else None  # noqa: E731
    return {
        "runs": n,
        "coverable_required": c_req,
        "client_recall": pct(c_hit, c_req),
        "our_recall_same_tests": pct(o_hit, c_req),
        "client_unneeded_per_case": round(c_nn / nn_runs, 2) if nn_runs else None,
        "our_unneeded_per_case": round(o_nn / nn_runs, 2) if nn_runs else None,
        "guard": pct(guard_ok, n),
        "optional_jobs_chosen_per_case": round(optional_chosen / n, 2) if n else None,
        "optional_jobs": len(cat.jobs) - len(cat.baseline),
        "jobs_chosen_share": {j: pct(jobs_chosen[j], n) for j in cat.jobs},
        "per_required_test": {t: {"required": s[0], "client": s[1], "ours": s[2]} for t, s in sorted(per_test.items())},
        "uncoverable_required": dict(uncoverable.most_common()),
        "client_misses": [{"case": c, "test": t, "runs": k} for (c, t), k in misses.most_common()],
        "client_misses_ours_found": dict(our_only.most_common()),
    }


def targets(m: dict) -> dict:
    return {
        "recall": m["client_recall"] is not None and m["client_recall"] >= m["our_recall_same_tests"] - 1.0,
        "unneeded": m["client_unneeded_per_case"] <= m["our_unneeded_per_case"] + 0.2,
        "guard": m["guard"] == 100.0,
    }


def report(name: str, m: dict, t: dict) -> str:
    ok = lambda b: "met" if b else "MISSED"  # noqa: E731
    lines = [f"== {name}: {m['runs']} runs",
             f"client recall {m['client_recall']}% vs ours {m['our_recall_same_tests']}% on the same "
             f"{m['coverable_required']} coverable required tests: {ok(t['recall'])}",
             f"unneeded per case: client {m['client_unneeded_per_case']} vs ours {m['our_unneeded_per_case']}: "
             f"{ok(t['unneeded'])}",
             f"guard {m['guard']}%: {ok(t['guard'])}",
             f"optional jobs chosen per case {m['optional_jobs_chosen_per_case']} of {m['optional_jobs']}; "
             f"share of runs per job: {m['jobs_chosen_share']}",
             f"required tests no catalogue job covers (left out of recall): {m['uncoverable_required']}",
             f"client misses where ours found the test: {m['client_misses_ours_found']}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Plan step 14.2 replay")
    ap.add_argument("results", nargs="+")
    ap.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE))
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    cat = client_catalogue.load(args.catalogue)
    if cat.errors:
        print("catalogue errors:", cat.errors)
        return 2
    sif = decide.stands_in_for(cat)
    labels = {c.id: {"required_tests": list(c.required_tests), "not_needed_tests": c.not_needed_tests}
              for c in load_cases()}
    our_baseline = set(load_catalogue().baseline)
    out = {"catalogue": Path(args.catalogue).name, "results": {}}
    all_ok = True
    for f in args.results:
        data = json.loads(Path(f).read_text(encoding="utf-8"))
        runs = [r for r in data["runs"] if r.get("split") == "dev"]
        m = replay(runs, cat, sif, labels, our_baseline)
        t = targets(m)
        all_ok &= all(t.values())
        out["results"][Path(f).name] = {"model": data.get("model"), "metrics": m, "targets_met": t}
        print(report(f"{Path(f).name} ({data.get('model')})", m, t))
        print()
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
