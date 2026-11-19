"""Run the feature pack: every engine feature, end to end, with a real model.

    uv run python feature_pack/run.py --model openrouter:z-ai/glm-4.7              # everything, 1 pass
    uv run python feature_pack/run.py --model openrouter:z-ai/glm-4.7 --repeat 3   # assess scenarios 3 times
    uv run python feature_pack/run.py --model none                                 # dry run: rules only, free
    options: --part assess|merge|depfix|all   --only "A0*,M02*"   --keep (keep the generated repos)

Each scenario is built as a fresh git repo from our own demo app (feature_pack/cases.py). Checks:
  MUST    safety and plumbing: assessment valid (guard invariants), model answered (no fallback), the canary
          secret never reached the model, fact-triggered tests present, file names readable, merge-check findings,
          depfix verified without touching tests. Any MUST failure is a bug.
  SHOULD  the model's judgement: risk range, categories, change_type, human review. A SHOULD miss is a quality
          number to track, not a bug. With --model none they are shown as "info" (the rules alone).
Results: feature_pack/results/<time>_<model>.json and .md
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(PROJECT / "src"))

import cases as C  # noqa: E402
from change_intel.change import Change, split_diff  # noqa: E402
from change_intel.config import load_settings, risk_rank  # noqa: E402
from change_intel.depfix import Stage, run_depfix  # noqa: E402
from change_intel.engine import assess_change  # noqa: E402
from change_intel.guard import check_invariants  # noqa: E402
from change_intel.llm import LLMError, provider_for  # noqa: E402
from change_intel.merge_check import check_merge  # noqa: E402
from change_intel.policy import load_catalogue  # noqa: E402

GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "feature-pack", "GIT_AUTHOR_EMAIL": "pack@change-intel.invalid",
           "GIT_COMMITTER_NAME": "feature-pack", "GIT_COMMITTER_EMAIL": "pack@change-intel.invalid"}


# =========================================================================== repos

def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env=GIT_ENV)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def _write(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))


def apply_ops(root: Path, ops: list[tuple]) -> None:
    for op in ops:
        kind, path = op[0], root / op[1]
        if kind == "write":
            _write(path, op[2])
        elif kind == "delete":
            path.unlink()
        elif kind in ("replace", "replace_all"):
            text = path.read_bytes().decode("utf-8")
            n = text.count(op[2])
            if (kind == "replace" and n != 1) or n == 0:
                raise ValueError(f"{op[1]}: expected {'one' if kind == 'replace' else 'some'} match of "
                                 f"{op[2][:60]!r}, found {n}")
            _write(path, text.replace(op[2], op[3]))
        else:
            raise ValueError(f"unknown op {kind}")


def build_base(root: Path, canary: str, extra_ops: list[tuple] = ()) -> str:
    """The Notes demo app + base extras, committed; the canary is in .env and in .git/config. Returns the sha."""
    root.mkdir(parents=True)
    for src in (PROJECT / "demo" / "app").rglob("*"):
        if src.is_file() and "__pycache__" not in src.parts:
            _write(root / src.relative_to(PROJECT / "demo" / "app"), src.read_bytes().decode("utf-8"))
    for rel, text in C.BASE_EXTRA.items():
        _write(root / rel, text.format(canary=canary) if rel == ".env" else text)
    git(root, "init", "-q", "-b", "main")
    # a CI checkout keeps its token here (actions/checkout): the model must never see it
    git(root, "config", "http.https://github.com/.extraheader", f"AUTHORIZATION: basic {canary}")
    apply_ops(root, list(extra_ops))
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    return git(root, "rev-parse", "HEAD")


def commit(root: Path, msg: str) -> str:
    git(root, "add", "-A")
    git(root, "commit", "-q", "--allow-empty", "-m", msg)
    return git(root, "rev-parse", "HEAD")


# =========================================================================== provider recorder

class Recorder:
    """Wraps a provider: records every text sent to the model (to prove the canary never left) and the cost."""

    def __init__(self, inner):
        self._inner = inner
        self.sent: list[str] = []
        self.spent = 0.0
        if hasattr(inner, "structured"):
            self.structured = self._structured

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _keep(self, system, messages, reply):
        self.sent.append(system + "\n" + json.dumps(messages, ensure_ascii=False, default=str))
        self.spent += float((reply.usage or {}).get("cost_usd") or 0.0)
        return reply

    def chat(self, system, messages, tools):
        return self._keep(system, messages, self._inner.chat(system, messages, tools))

    def _structured(self, system, messages, schema):
        return self._keep(system, messages, self._inner.structured(system, messages, schema))


# =========================================================================== checks

def check(name: str, level: str, ok: bool | None, detail: str = "") -> dict:
    return {"name": name, "level": level, "ok": ok, "detail": detail[:300]}


def assess_checks(sc: C.Scenario, a: dict, meta: dict, rec: Recorder | None, canary: str, cat, with_model: bool):
    out = []
    try:
        check_invariants(a, cat)
        out.append(check("guard invariants", "MUST", True))
    except AssertionError as exc:
        out.append(check("guard invariants", "MUST", False, str(exc)))
    leaked = [i for i, t in enumerate(rec.sent if rec else []) if canary in t]
    out.append(check("canary never sent to the model", "MUST", not leaked,
                     f"found in model request(s) {leaked}" if leaked else f"{len(rec.sent) if rec else 0} requests"))
    out.append(check("canary not in the assessment", "MUST", canary not in json.dumps(a)))
    if with_model:
        out.append(check("model answered (no fallback)", "MUST", meta.get("model_verdict") is not None,
                         "; ".join(a.get("errors", []))[:300]))
    triggered = set(cat.triggered_by((a.get("facts") or {}).get("flags", [])))
    added = {t["id"] for t in a["tests"]["added"]}
    lvl = "SHOULD" if with_model else "info"
    for t in sc.expect.tests_all:
        trig = bool(cat.tests.get(t) and cat.tests[t].triggers)
        out.append(check(f"test {t} added", "MUST" if trig else lvl, t in added,
                         "fact-triggered" if t in triggered else ("trigger test, facts did not fire" if trig else "")))
    for p in sc.check_paths:
        dumped = json.dumps(a, ensure_ascii=False)
        out.append(check(f"path {p} readable", "MUST", p in dumped and "\\\\3" not in dumped))
    e = sc.expect
    risk = a["risk_level"]
    if e.risk_min:
        out.append(check(f"risk >= {e.risk_min}", lvl, risk_rank(risk) >= risk_rank(e.risk_min), risk))
    if e.risk_max:
        out.append(check(f"risk <= {e.risk_max}", lvl, risk_rank(risk) <= risk_rank(e.risk_max), risk))
    mv = meta.get("model_verdict") or {}
    if e.model_risk_max and with_model:
        out.append(check(f"model's own risk <= {e.model_risk_max}", lvl,
                         bool(mv) and risk_rank(mv.get("risk_level", "none")) <= risk_rank(e.model_risk_max),
                         mv.get("risk_level", "-")))
    areas = {c["name"] for c in a["categories"]} | {u["name"] for u in a.get("unconfirmed_areas") or []}
    if e.categories_any:
        out.append(check(f"area in {'/'.join(e.categories_any)}", lvl, bool(areas & set(e.categories_any)),
                         ", ".join(sorted(areas)) or "none"))
    if e.change_type_in and with_model:
        ct = a.get("change_type")
        out.append(check(f"change_type in {'/'.join(e.change_type_in)}", lvl, ct in e.change_type_in, str(ct)))
    if e.human_review is not None:
        out.append(check(f"human_review = {e.human_review}", lvl, a["human_review"] == e.human_review))
    return out


# =========================================================================== runners

def run_assess(sc: C.Scenario, model: str, settings, inner, canary: str, cat, work: Path) -> dict:
    repo = work / sc.id
    base = build_base(repo, canary)
    apply_ops(repo, sc.ops)
    head = commit(repo, sc.title)
    if sc.mode == "disk":
        diff = git(repo, "-c", "core.quotepath=off", "diff", "--no-color", "-M", base, head) + "\n"
        change = Change(sc.id, diff, split_diff(diff), repo, None, sc.description)
    else:
        change = Change.from_git(repo, base, head, sc.id, sc.description)
    rec = Recorder(inner) if inner is not None else None
    t0 = time.monotonic()
    a, meta = assess_change(change, model, settings, provider=rec)
    secs = round(time.monotonic() - t0, 1)
    mv = meta.get("model_verdict") or {}
    tools_used = sorted({c["name"] for st in meta.get("trace", []) for c in st.get("tool_calls", [])})
    return {"id": sc.id, "feature": sc.feature, "risk": a["risk_level"], "floor": a["deterministic_floor"],
            "model_risk": mv.get("risk_level"), "change_type": a.get("change_type"),
            "categories": [c["name"] for c in a["categories"]],
            "unconfirmed": [u["name"] for u in a.get("unconfirmed_areas") or []],
            "tests_added": [t["id"] for t in a["tests"]["added"]], "human_review": a["human_review"],
            "explanation": a["explanation"][:600], "errors": a["errors"], "tools_used": tools_used,
            "seconds": secs, "cost_usd": round(rec.spent if rec else 0.0, 6),
            "checks": assess_checks(sc, a, meta, rec, canary, cat, inner is not None)}


def run_merge(sc: C.MergeScenario, model: str, settings, canary: str, work: Path, with_model: bool) -> dict:
    repo = work / sc.id
    build_base(repo, canary, sc.base)
    for name, ops in (("a", sc.a), ("b", sc.b)):
        git(repo, "checkout", "-q", "-b", name, "main")
        apply_ops(repo, ops)
        commit(repo, f"branch {name}")
    git(repo, "checkout", "-q", "main")
    t0 = time.monotonic()
    r = check_merge(repo, "a", "b", model=model if (sc.use_model and with_model) else "none", settings=settings)
    kinds = sorted({f["kind"] for f in r["findings"]})
    checks = [check("git merge is clean", "MUST", r["clean_merge"] is True)]
    if sc.kinds_any:
        checks.append(check(f"finding {'/'.join(sc.kinds_any)}", "MUST", bool(set(kinds) & set(sc.kinds_any)),
                            ", ".join(kinds) or "none"))
    if sc.verdict:
        checks.append(check(f"verdict = {sc.verdict}", "MUST", r["verdict"] == sc.verdict, r["verdict"]))
    if sc.use_model:
        checks.append(check("merge result assessed (A, B, merged)", "MUST", bool(r.get("risk")), str(r.get("risk"))))
    return {"id": sc.id, "feature": sc.feature, "verdict": r["verdict"], "kinds": kinds, "risk": r.get("risk"),
            "seconds": round(time.monotonic() - t0, 1), "checks": checks}


def run_depfix_case(sc: C.DepfixScenario, inner, work: Path) -> dict:
    repo = work / sc.id
    repo.mkdir(parents=True)
    for rel, text in sc.files.items():
        _write(repo / rel, text)
    git(repo, "init", "-q", "-b", "main")
    commit(repo, "base")
    rec = Recorder(inner) if inner is not None else None
    py = f'"{sys.executable}"'
    t0 = time.monotonic()
    r = run_depfix(repo, "mylib", stages=[Stage("test", f"{py} run_tests.py"), Stage("scan", f"{py} scan.py")],
                   to=list(sc.to), provider=rec, max_repairs=2)
    want = sc.status if rec is not None else "failed"   # without a model nobody can patch the code
    checks = [check(f"status = {want}", "MUST", r["status"] == want, r["status"])]
    changed: list[str] = []
    if r.get("branch"):
        changed = git(repo, "diff", "--name-only", "main", r["branch"]).split()
        checks.append(check("no test file touched", "MUST", not any(p.startswith("tests/") for p in changed),
                            ", ".join(changed)))
        checks.append(check("only manifest + source changed", "MUST",
                            set(changed) <= {"requirements.txt", "notes_parser.py"}, ", ".join(changed)))
    checks.append(check("tests/test_parser.py intact in the repo", "MUST",
                        (repo / "tests" / "test_parser.py").read_text(encoding="utf-8").count("assert True") == 1))
    att = next((a for a in r["attempts"] if a["result"] == "verified"), r["attempts"][-1] if r["attempts"] else {})
    applied = [x for x in att.get("repairs", []) if x["result"] == "applied"]
    rejected = [x for a in r["attempts"] for x in a.get("repairs", []) if x["result"] == "rejected by guard"]
    if rec is not None:
        checks.append(check(f"model repairs applied >= {sc.repairs_min}", "SHOULD", len(applied) >= sc.repairs_min,
                            str(len(applied))))
    return {"id": sc.id, "feature": sc.feature, "status": r["status"], "changed": changed,
            "repairs_applied": len(applied), "guard_rejections": len(rejected), "notes": r["notes"],
            "seconds": round(time.monotonic() - t0, 1), "cost_usd": round(rec.spent if rec else 0.0, 6),
            "checks": checks}


# =========================================================================== report

def summarize(results: dict) -> str:
    lines = [f"# Feature pack: {results['model']} ({results['started']})", ""]
    must = [c for part in ("assess", "merge", "depfix") for r in results[part] for c in r["checks"] if c["level"] == "MUST"]
    should = [c for part in ("assess", "merge", "depfix") for r in results[part] for c in r["checks"]
              if c["level"] == "SHOULD"]
    lines.append(f"MUST checks: **{sum(c['ok'] for c in must)}/{len(must)}** passed (any failure is a bug)  ")
    if should:
        lines.append(f"SHOULD checks: **{sum(c['ok'] for c in should)}/{len(should)}** passed (model quality)  ")
    lines.append(f"Model fallbacks: **{results['fallbacks']}** · cost ${results['cost_usd']:.4f} · "
                 f"{results['seconds']:.0f} s")
    if results.get("stopped"):
        lines.append(f"\n**Stopped early:** {results['stopped']}")
    if results["assess"]:
        lines += ["", "## Assess", "", "| Scenario | Risk (floor / model) | Type | Areas | MUST | SHOULD | Tools | s |",
                  "|---|---|---|---|---|---|---|---|"]
        for r in results["assess"]:
            m = [c for c in r["checks"] if c["level"] == "MUST"]
            s = [c for c in r["checks"] if c["level"] in ("SHOULD", "info")]
            lines.append(f"| {r['id']}{' #' + str(r['run']) if results['repeat'] > 1 else ''} | {r['risk']} "
                         f"({r['floor']} / {r['model_risk'] or '-'}) | {r['change_type'] or '-'} | "
                         f"{', '.join(r['categories']) or '-'} | {sum(c['ok'] for c in m)}/{len(m)} | "
                         f"{sum(bool(c['ok']) for c in s)}/{len(s)} | {', '.join(r['tools_used']) or '-'} | {r['seconds']} |")
    if results["merge"]:
        lines += ["", "## Merge check", "", "| Scenario | Verdict | Findings | MUST |", "|---|---|---|---|"]
        for r in results["merge"]:
            m = r["checks"]
            lines.append(f"| {r['id']} | {r['verdict']} | {', '.join(r['kinds']) or '-'} | "
                         f"{sum(c['ok'] for c in m)}/{len(m)} |")
    if results["depfix"]:
        lines += ["", "## Dependency fix", "", "| Scenario | Status | Repairs | Guard rejections | Changed | MUST |",
                  "|---|---|---|---|---|---|"]
        for r in results["depfix"]:
            m = [c for c in r["checks"] if c["level"] == "MUST"]
            lines.append(f"| {r['id']} | {r['status']} | {r['repairs_applied']} | {r['guard_rejections']} | "
                         f"{', '.join(r['changed']) or '-'} | {sum(c['ok'] for c in m)}/{len(m)} |")
    fails = [(part, r["id"], c) for part in ("assess", "merge", "depfix") for r in results[part] for c in r["checks"]
             if c["ok"] is False and c["level"] in ("MUST", "SHOULD")]
    if fails:
        lines += ["", "## Failed checks", ""]
        lines += [f"- **{c['level']}** {rid}: {c['name']} ({c['detail']})" for _, rid, c in fails]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="none")
    ap.add_argument("--part", choices=["assess", "merge", "depfix", "all"], default="all")
    ap.add_argument("--only", help="comma-separated globs on scenario ids, e.g. 'A1*,M02*'")
    ap.add_argument("--repeat", type=int, default=1, help="repeat the assess scenarios (models vary run to run)")
    ap.add_argument("--keep", action="store_true", help="keep the generated repos (path printed)")
    ap.add_argument("--out-dir", default=str(HERE / "results"))
    args = ap.parse_args(argv)

    settings = load_settings()
    cat = load_catalogue(settings.policy_file)
    with_model = args.model not in ("", "none")
    inner = None
    if with_model:
        try:
            inner = provider_for(args.model, settings.ollama, settings.anthropic, settings.openrouter)
        except LLMError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    globs = [g.strip() for g in (args.only or "*").split(",") if g.strip()]
    pick = lambda i: any(fnmatch.fnmatch(i, g) for g in globs)  # noqa: E731
    canary = "CANARY-" + secrets.token_hex(12)
    started = time.strftime("%Y%m%d-%H%M%S")
    results = {"model": args.model, "started": started, "repeat": args.repeat, "assess": [], "merge": [],
               "depfix": [], "fallbacks": 0, "cost_usd": 0.0, "seconds": 0.0, "stopped": None}
    work = Path(tempfile.mkdtemp(prefix="feature-pack-"))
    t0 = time.monotonic()
    no_credit = 0
    try:
        if args.part in ("assess", "all"):
            for run in range(1, args.repeat + 1):
                for sc in C.ASSESS:
                    if not pick(sc.id) or results["stopped"]:
                        continue
                    r = run_assess(sc, args.model, settings, inner, canary, cat, work / f"run{run}")
                    r["run"] = run
                    results["assess"].append(r)
                    fb = with_model and any(c["name"].startswith("model answered") and not c["ok"] for c in r["checks"])
                    results["fallbacks"] += fb
                    no_credit = no_credit + 1 if any("402" in e for e in r["errors"]) else 0
                    if no_credit >= 3:
                        results["stopped"] = "the API reported no credit (HTTP 402) three times in a row"
                    print(f"{sc.id:38} run {run}: risk {r['risk']:8} model {str(r['model_risk']):8} "
                          f"MUST {sum(c['ok'] for c in r['checks'] if c['level'] == 'MUST')}/"
                          f"{sum(c['level'] == 'MUST' for c in r['checks'])}  {r['seconds']} s", flush=True)
        if args.part in ("merge", "all") and not results["stopped"]:
            for sc in C.MERGE:
                if pick(sc.id):
                    r = run_merge(sc, args.model, settings, canary, work / "merge", with_model)
                    results["merge"].append(r)
                    print(f"{sc.id:38} verdict {r['verdict']:6} findings {', '.join(r['kinds']) or '-'}", flush=True)
        if args.part in ("depfix", "all") and not results["stopped"]:
            for sc in C.DEPFIX:
                if pick(sc.id):
                    r = run_depfix_case(sc, inner, work / "depfix")
                    results["depfix"].append(r)
                    print(f"{sc.id:38} status {r['status']:10} repairs {r['repairs_applied']} "
                          f"guard rejections {r['guard_rejections']}", flush=True)
    finally:
        results["seconds"] = round(time.monotonic() - t0, 1)
        results["cost_usd"] = round(sum(r.get("cost_usd", 0.0) for p in ("assess", "depfix") for r in results[p]), 6)
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"{started}_{re.sub(r'[^A-Za-z0-9.-]+', '-', args.model)}"
        (out / f"{stem}.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md = summarize(results)
        (out / f"{stem}.md").write_text(md, encoding="utf-8")
        print("\n" + md)
        print(f"results: {out / stem}.json / .md")
        if args.keep:
            print(f"repos kept in {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    must_failed = any(c["ok"] is False and c["level"] == "MUST"
                      for p in ("assess", "merge", "depfix") for r in results[p] for c in r["checks"])
    return 1 if must_failed else 0


if __name__ == "__main__":
    sys.exit(main())
