"""Score the manual QA triage (plan steps 19.5 / 19.6) against the QA cases (`benchmark/qa_cases/`).

    uv run python benchmark/score_qa.py --split qa_dev                    # tune on this
    uv run python benchmark/score_qa.py --split qa_holdout --open-sealed  # 19.6: once, frozen code

Rules only (no model): one run per revision, not three passes. The engine assesses each `change.patch` with
`--model none` and its `manual_qa` is compared with `[labels.qa]`. Prints the metrics of the guide, the 3x3 confusion
matrix and counts; with `--cases` also each case's label and prediction (dev only: never for the sealed split).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from change_intel.change import Change  # noqa: E402
from change_intel.config import Settings  # noqa: E402
from change_intel.engine import assess_change  # noqa: E402
from change_intel.llm import provider_for  # noqa: E402

QA_DIR = Path(__file__).resolve().parent / "qa_cases"
RESULTS = Path(__file__).resolve().parent / "results"
LEVELS = ("none", "consider", "required")
TARGETS = {"required_recall": (0.85, ">="), "required_precision": (0.75, ">="), "required_on_none": (0.10, "<="),
           "any_on_none": (0.15, "<="), "macro_f1": (0.70, ">="), "file_hit_at_3": (0.85, ">=")}


def load(split: str) -> list[dict]:
    out = []
    for d in sorted(p for p in QA_DIR.iterdir() if (p / "case.toml").is_file()):
        t = tomllib.loads((d / "case.toml").read_text(encoding="utf-8"))
        if t.get("split") == split:
            m = re.match(r"https://github\.com/([^/]+)/([^/]+)/pull/(\d+)", t.get("source_url", ""))
            out.append({"id": t["id"], "dir": d, "label": t["labels"]["qa"], "title": t.get("title", ""),
                        "repo": f"{m[1]}__{m[2]}" if m else "", "head": f"refs/pr/{m[3]}" if m else ""})
    return out


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def metrics(rows: list[dict]) -> dict:
    """rows: [{"gold": level, "pred": level, "gold_files": [...], "hotspot_files": [...]}]. Pure, unit-tested."""
    conf = {g: {p: 0 for p in LEVELS} for g in LEVELS}
    for r in rows:
        conf[r["gold"]][r["pred"]] += 1
    req = [r for r in rows if r["gold"] == "required"]
    pred_req = [r for r in rows if r["pred"] == "required"]
    none = [r for r in rows if r["gold"] == "none"]
    f1s = []
    for lv in LEVELS:
        tp = conf[lv][lv]
        fp = sum(conf[g][lv] for g in LEVELS if g != lv)
        fn = sum(conf[lv][p] for p in LEVELS if p != lv)
        f1s.append(2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0)
    pos = [r for r in rows if r["gold"] != "none"]               # hit@3 over every gold-positive case (a miss counts)
    hits = sum(1 for r in pos if set(r["gold_files"]) & set(r["hotspot_files"][:3]))
    return {"cases": len(rows), "confusion": conf,
            "required_recall": _ratio(sum(r["pred"] == "required" for r in req), len(req)),
            "required_precision": _ratio(sum(r["gold"] == "required" for r in pred_req), len(pred_req)),
            "required_on_none": _ratio(sum(r["pred"] == "required" for r in none), len(none)),
            "any_on_none": _ratio(sum(r["pred"] != "none" for r in none), len(none)),
            "macro_f1": round(sum(f1s) / 3, 4),
            "file_hit_at_3": _ratio(hits, len(pos)),
            "counts": {"required": len(req), "predicted_required": len(pred_req), "none": len(none),
                       "gold_positive": len(pos), "file_hits": hits}}


def run(cases: list[dict], model: str = "none", repos: Path | None = None, jobs: int = 1) -> tuple[list[dict], dict]:
    """Rules-only `manual_qa`, plus (with a model) only the optional QA question: the security assessment stays
    rules-only here, since the QA triage reads none of its output (cheaper, same `manual_qa`). With `repos`
    (benchmark/fetch_qa_repos.py) the QA question also reads the project at the pull request's head and its title, as in
    a pipeline (plan step 25.1)."""
    s = Settings()
    provider = None
    if model not in ("", "none"):
        s.agent.qa_model = True
        provider = provider_for(model, s.ollama, s.anthropic, s.openrouter)
    rows, total = [], {"cost_usd": 0.0, "model_errors": 0, "dropped_hotspots": 0, "plans_dropped": 0, "no_repository": 0}

    def one(c: dict):
        ch = Change.from_diff(c["dir"] / "change.patch", change_id="qa-case")
        if repos is not None and provider is not None:
            ch.qa_description = c["title"]
            if (repos / c["repo"]).is_dir():
                ch.repo, ch.head = repos / c["repo"], c["head"]
        return assess_change(ch, model, s, provider=provider, security_model=False)
    with ThreadPoolExecutor(max(1, jobs)) as pool:
        results = list(pool.map(one, cases))
    for c, (a, meta) in zip(cases, results):
        total["no_repository"] += int(repos is not None and not (repos / c["repo"]).is_dir())
        total["plans_dropped"] += sum((x or {}).get("plans_dropped", 0) for x in meta.get("qa_model") or [])
        mq = a.get("manual_qa") or {}
        total["cost_usd"] = round(total["cost_usd"] + (meta.get("usage", {}).get("cost_usd") or 0), 6)
        total["model_errors"] += sum(1 for e in a.get("errors", []) if "manual QA model" in str(e))
        total["dropped_hotspots"] += sum((x or {}).get("dropped", 0) for x in meta.get("qa_model") or [])
        rows.append({"id": c["id"], "gold": c["label"]["level"], "pred": mq.get("level", "none"),
                     "gold_rules": c["label"].get("rules", []), "pred_rules": [x.get("label") for x in mq.get("reasons", [])],
                     "gold_files": c["label"].get("files", []),
                     "hotspot_files": [h.get("file") for h in mq.get("hotspots", [])],
                     "scores": meta.get("qa_scores"), "cost_usd": meta.get("usage", {}).get("cost_usd"),
                     "model_levels": [(x or {}).get("level") for x in meta.get("qa_model") or []],
                     "manual_qa": mq})
    return rows, total


def report(m: dict) -> str:
    def f(v):
        return "n/a" if v is None else f"{v * 100:.1f}%"
    lines = [f"manual QA, {m['cases']} cases (required {m['counts']['required']}, none {m['counts']['none']})", ""]
    for k, (t, op) in TARGETS.items():
        v = m[k]
        ok = v is not None and (v >= t if op == ">=" else v <= t)
        shown = f"{v:.3f}" if k == "macro_f1" and v is not None else f(v)
        lines.append(f"{k:<20} {shown:>8}  {op} {t if k == 'macro_f1' else f'{t * 100:.0f}%'}  {'PASS' if ok else 'FAIL'}")
    lines += ["", "confusion (rows gold, columns predicted): none / consider / required"]
    for g in LEVELS:
        lines.append(f"  {g:<9} " + "  ".join(f"{m['confusion'][g][p]:>3}" for p in LEVELS))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--split", choices=["qa_dev", "qa_holdout", "qa_holdout2", "qa_holdout3"], default="qa_dev")
    ap.add_argument("--open-sealed", action="store_true", help="required for qa_holdout (scored once, plan step 19.6)")
    ap.add_argument("--cases", action="store_true", help="print each case (qa_dev only)")
    ap.add_argument("--model", default="none", help="also ask this model the optional QA question (exploratory)")
    ap.add_argument("--repos", type=Path, help="projects fetched by fetch_qa_repos.py: the model also reads the code around")
    ap.add_argument("--jobs", type=int, default=1, help="cases asked at the same time (model runs)")
    ap.add_argument("--no-save", action="store_true")
    a = ap.parse_args(argv)
    if a.split != "qa_dev" and not a.open_sealed:
        print(f"error: {a.split} is sealed: it is scored once with frozen code (plan steps 19.6 / 20.5); pass --open-sealed",
              file=sys.stderr)
        return 2
    if a.cases and a.split != "qa_dev":
        print("error: --cases is for qa_dev only", file=sys.stderr)
        return 2
    rows, total = run(load(a.split), a.model, a.repos, a.jobs)
    m = metrics(rows)
    print(report(m))
    if a.model != "none":
        print(f"\nmodel {a.model}: cost ${total['cost_usd']:.4f}, QA question errors {total['model_errors']}, "
              f"model hotspots dropped (quote not a changed line) {total['dropped_hotspots']}, "
              f"test plans dropped {total['plans_dropped']}, cases without their project {total['no_repository']}")
    if a.cases:
        print()
        for r in rows:
            mark = "ok " if r["gold"] == r["pred"] else "-- "
            print(f"{mark}{r['id']:<60} gold {r['gold']:<9}{','.join(r['gold_rules']):<10} pred {r['pred']:<9}"
                  f"{','.join(x for x in r['pred_rules'] if x)}")
    if not a.no_save:
        RESULTS.mkdir(exist_ok=True)
        tag = "" if a.model == "none" else "_" + a.model.replace("/", "-").replace(":", "-")
        out = RESULTS / f"{time.strftime('%Y%m%d-%H%M%S')}_manual-qa_{a.split}{tag}.json"
        out.write_text(json.dumps({"split": a.split, "model": a.model, "passes": 1, "totals": total, "metrics": m,
                                   "runs": rows if a.split == "qa_dev" else [
                                       {k: r[k] for k in ("id", "gold", "pred")} for r in rows]}, indent=1),
                       encoding="utf-8")
        print(f"\nresults: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
