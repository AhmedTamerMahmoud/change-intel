"""M3 suite: the merge logic-bug check and the dependency auto-fix, measured (not the benchmark; do not tune on it).

    uv run python live_suite/m3.py --model none                                          # free
    uv run python live_suite/m3.py --model openrouter:z-ai/glm-4.7 --repeat 3            # with the model

    --part pairs|real|deps|all   --only "MP0*,DF01*"   --keep   --pairs-per-repo N

Parts:
  pairs  35 planted branch pairs on a small multi-module app (m3_cases.PAIRS): bugs git cannot see, and clean pairs
  real   consecutive commits of public projects (flask, click, hono) replayed as two branches from one base. They were
         merged one after the other in real life, so a finding there is a false alarm (listed for a manual look)
  deps   real dependency upgrades with real installs (uv / npm), the project's tests and an OSV scan as stages;
         a verified result is re-checked independently on the produced branch

With a model, every merge check runs with it (A, B and the merge result assessed, as `merge-check --model` does), and
depfix may ask it for a code patch. Results: live_suite/results/<time>_m3_<model>.json and .md. Exit 1 on a MUST failure.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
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

import m3_cases as C  # noqa: E402
from change_intel import engine  # noqa: E402
from change_intel.config import load_settings, risk_rank  # noqa: E402
from change_intel.depfix import Stage, run_depfix  # noqa: E402
from change_intel.llm import LLMError, provider_for  # noqa: E402
from change_intel.merge_check import check_merge  # noqa: E402

PRESENT_STATE = False   # --present-state: A plays the base branch now (plan step 21.1)

GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "m3-suite", "GIT_AUTHOR_EMAIL": "m3@change-intel.invalid",
           "GIT_COMMITTER_NAME": "m3-suite", "GIT_COMMITTER_EMAIL": "m3@change-intel.invalid"}
PY = sys.executable
STAGE = HERE / "m3_stage.py"
CACHE = HERE / ".cache" / "repos"
PARTS = ("pairs", "real", "deps", "reach", "mitigate")


def git_raw(repo: Path, *args: str) -> bytes:
    r = subprocess.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", *args], capture_output=True, env=GIT_ENV)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])}: {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return r.stdout


def git(repo: Path, *args: str, check: bool = True, input: bytes | None = None) -> str:
    r = subprocess.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
                       capture_output=True, env=GIT_ENV, input=input)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])}: {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return r.stdout.decode("utf-8", "replace").strip()


def check(name: str, level: str, ok: bool | None, detail: str = "") -> dict:
    return {"name": name, "level": level, "ok": ok, "detail": str(detail)[:300]}


class Recorder:
    """Wraps a provider: counts requests, money, and verdicts that fell back to the rules."""

    def __init__(self, inner):
        self._inner, self.requests, self.spent = inner, 0, 0.0
        if hasattr(inner, "structured"):
            self.structured = lambda s, m, sc: self._keep(inner.structured(s, m, sc))
        if hasattr(inner, "chat_thinking"):
            self.chat_thinking = lambda s, m: self._keep(inner.chat_thinking(s, m))

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _keep(self, reply):
        self.requests += 1
        self.spent += float((reply.usage or {}).get("cost_usd") or 0.0)
        return reply

    def chat(self, system, messages, tools):
        return self._keep(self._inner.chat(system, messages, tools))


class AssessSpy:
    """Replaces engine.assess_change while a merge check runs: gives it the recording provider, notes fallbacks."""

    def __init__(self, rec: Recorder | None):
        self.rec, self.orig, self.fallbacks, self.errors, self.calls = rec, engine.assess_change, 0, [], 0

    def __call__(self, change, model="none", settings=None, provider=None):
        self.calls += 1
        a, meta = self.orig(change, model, settings, provider=self.rec if self.rec is not None else provider)
        if self.rec is not None and meta.get("model_verdict") is None:
            self.fallbacks += 1
            self.errors += a.get("errors", [])[:2]
        return a, meta

    def __enter__(self):
        engine.assess_change = self
        return self

    def __exit__(self, *exc):
        engine.assess_change = self.orig


# =========================================================================== pairs

def apply_ops(root: Path, ops: list[tuple]) -> None:
    for op in ops:
        kind, rel = op[0], op[1]
        p = root / rel
        if kind == "write":
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(op[2], encoding="utf-8", newline="\n")
        elif kind == "append":
            p.write_text(p.read_text(encoding="utf-8") + op[2], encoding="utf-8", newline="\n")
        elif kind == "replace":
            text = p.read_text(encoding="utf-8")
            if op[2] not in text:
                raise ValueError(f"scenario bug: {op[2][:60]!r} not in {rel}")
            p.write_text(text.replace(op[2], op[3]), encoding="utf-8", newline="\n")
        elif kind == "delete":
            p.unlink()


def build_pair(pair: C.Pair, root: Path) -> None:
    root.mkdir(parents=True)
    apply_ops(root, [("write", k, v) for k, v in C.BASE.items()])
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    for name, ops in (("a", pair.a), ("b", pair.b)):
        git(root, "checkout", "-q", "-b", name, "main")
        apply_ops(root, ops)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", f"branch {name}")
    git(root, "checkout", "-q", "main")


def merge_checks(r: dict, spy: AssessSpy, with_model: bool) -> list[dict]:
    """Invariants every report must keep, whatever the scenario."""
    top = r["risk_level"]
    out = [
        check("verdict matches the worst finding", "MUST",
              r["verdict"] == ("block" if risk_rank(top) >= risk_rank("high") else
                               "review" if r["findings"] or r["clean_merge"] is not True else "ok"), r["verdict"]),
        check("human review when a finding is >= medium", "MUST",
              r["human_review"] == (risk_rank(top) >= risk_rank("medium") or r["clean_merge"] is False)),
        check("full test suite required when there is a finding", "MUST",
              ("full_test_suite_on_merge_result" in r["required_tests"]) == bool(r["findings"])),
        check("every finding has evidence", "MUST", all(f.get("evidence") for f in r["findings"])),
    ]
    if with_model:
        out.append(check("model answered on A, B and merged (no fallback)", "MUST", spy.fallbacks == 0,
                         "; ".join(spy.errors)[:300]))
    return out


def run_pair(pair: C.Pair, model: str, settings, rec, work: Path) -> dict:
    root = work / pair.id
    build_pair(pair, root)
    with_model = model != "none"
    t0 = time.monotonic()
    spent0 = rec.spent if rec else 0.0
    test_cmd = f'"{PY}" run_tests.py' if pair.test_cmd else None
    try:
        with AssessSpy(rec) as spy:
            r = check_merge(root, "a", "b", model=model, settings=settings, test_cmd=test_cmd, test_timeout=120,
                            present_state=PRESENT_STATE)
    except Exception as exc:  # a crash is a bug, recorded as a MUST failure
        return {"id": pair.id, "feature": pair.feature, "expect": pair.expect, "limit": pair.limit,
                "needs_model": pair.model, "crash": f"{type(exc).__name__}: {exc}"[:300], "kinds": [], "caught": None,
                "checks": [check("no crash", "MUST", False, f"{type(exc).__name__}: {exc}")], "seconds": 0, "cost_usd": 0}
    kinds = sorted({f["kind"] for f in r["findings"]})
    checks = [check("no crash", "MUST", True), check("git merge is clean", "MUST", r["clean_merge"] is True)]
    checks += merge_checks(r, spy, with_model)
    if pair.expect == "bug":
        caught = bool(set(kinds) & set(pair.kinds))
        level = "SHOULD" if (pair.limit or (pair.model and not with_model)) else "MUST"
        if pair.model:
            level = "SHOULD"          # emergent risk is a model judgement
        checks.append(check(f"caught ({'/'.join(pair.kinds)})", level, caught, ", ".join(kinds) or "no finding"))
        if pair.severity_min and caught:
            checks.append(check(f"severity >= {pair.severity_min}", "SHOULD",
                                risk_rank(r["risk_level"]) >= risk_rank(pair.severity_min), r["risk_level"]))
    else:
        caught = None
        structural = [k for k in kinds if k != "emergent_risk"]
        checks.append(check("no structural finding on a clean pair", "MUST", not structural, ", ".join(structural)))
        checks.append(check("no finding at all (verdict ok)", "SHOULD", not kinds, ", ".join(kinds)))
    return {"id": pair.id, "feature": pair.feature, "expect": pair.expect, "limit": pair.limit, "needs_model": pair.model,
            "verdict": r["verdict"], "risk_level": r["risk_level"], "kinds": kinds, "caught": caught,
            "risk": r.get("risk"), "findings": [{k: f[k] for k in ("kind", "severity", "title")} for f in r["findings"]],
            "tests": r.get("tests"), "checks": checks, "seconds": round(time.monotonic() - t0, 1),
            "cost_usd": round((rec.spent if rec else 0.0) - spent0, 6)}


# =========================================================================== real history

def clone(repo: dict) -> Path:
    dest = CACHE / repo["name"]
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", "--single-branch", "--depth", "400", repo["url"], str(dest)], check=True)
    return dest


def real_pairs(repo: dict, n: int) -> list[dict]:
    """Consecutive first-parent steps P -> c1 -> c2 touching source files: A = c1, B = c2's own change on P."""
    src = clone(repo)
    exts = (".py",) if repo["lang"] == "py" else (".ts", ".tsx", ".js")
    steps = git(src, "rev-list", "--first-parent", "-n", "300", "HEAD").split()
    out = []
    used: set[str] = set()
    for c2, c1, p in zip(steps, steps[1:], steps[2:]):
        if len(out) >= n:
            break
        if {c1, c2} & used:          # pairs do not share commits
            continue
        f1 = git(src, "diff", "--name-only", p, c1).split()
        f2 = git(src, "diff", "--name-only", c1, c2).split()
        code = lambda fs: [f for f in fs if f.endswith(exts) and "test" not in f.lower()]   # noqa: E731
        if not code(f1) or not code(f2) or set(f1) & set(f2):
            continue
        d1 = git(src, "diff", p, c1)
        d2 = git(src, "diff", c1, c2)
        if not (200 < len(d1) < 40000 and 200 < len(d2) < 40000):
            continue
        out.append({"id": f"R-{repo['name']}-{c1[:7]}-{c2[:7]}", "repo": repo["name"], "p": p, "c1": c1, "c2": c2,
                    "subject_a": git(src, "log", "-1", "--format=%s", c1)[:90],
                    "subject_b": git(src, "log", "-1", "--format=%s", c2)[:90]})
        used |= {c1, c2}
    return out


def run_real(rp: dict, model: str, settings, rec, work: Path) -> dict:
    src = CACHE / rp["repo"]
    root = work / rp["id"]
    subprocess.run(["git", "clone", "-q", "--no-checkout", str(src), str(root)], check=True, capture_output=True)
    git(root, "branch", "-f", "a", rp["c1"])
    git(root, "checkout", "-q", "-b", "b", rp["p"])
    patch = git_raw(src, "diff", "--binary", rp["c1"], rp["c2"])
    try:
        git(root, "apply", "--index", input=patch)
    except RuntimeError as exc:      # B's change does not apply on P without A: not a usable pair
        shutil.rmtree(root, ignore_errors=True)
        return {**rp, "skipped": str(exc)[:200], "kinds": [], "checks": [], "seconds": 0, "cost_usd": 0}
    git(root, "commit", "-q", "-m", "B: " + rp["subject_b"])
    t0 = time.monotonic()
    spent0 = rec.spent if rec else 0.0
    try:
        with AssessSpy(rec) as spy:
            r = check_merge(root, "a", "b", model=model, settings=settings, present_state=PRESENT_STATE)
    except Exception as exc:
        return {**rp, "crash": f"{type(exc).__name__}: {exc}"[:300], "kinds": [],
                "checks": [check("no crash", "MUST", False, f"{type(exc).__name__}: {exc}")], "seconds": 0, "cost_usd": 0}
    kinds = sorted({f["kind"] for f in r["findings"]})
    checks = [check("no crash", "MUST", True), check("git merge is clean", "MUST", r["clean_merge"] is True)]
    checks += merge_checks(r, spy, model != "none")
    checks.append(check("no finding (merged fine in real life)", "SHOULD", not kinds, ", ".join(kinds)))
    shutil.rmtree(root, ignore_errors=True)
    return {**rp, "verdict": r["verdict"], "risk_level": r["risk_level"], "kinds": kinds, "risk": r.get("risk"),
            "findings": [{k: f[k] for k in ("kind", "severity", "title", "why")} for f in r["findings"]],
            "checks": checks, "seconds": round(time.monotonic() - t0, 1),
            "cost_usd": round((rec.spent if rec else 0.0) - spent0, 6)}


# =========================================================================== depfix

def stages_for(d: C.Dep) -> list[Stage]:
    base = f'"{PY}" "{STAGE}"'
    install = f"{base} install {{worktree}} {d.ecosystem}" + (f" {d.python}" if d.ecosystem == "pypi" else "")
    return [Stage("install", install), Stage("test", f"{base} test {{worktree}} {d.ecosystem}"),
            Stage("scan", f"{base} scan {{worktree}} {d.ecosystem} {d.package}")]


def reverify(repo: Path, branch: str, d: C.Dep) -> tuple[bool, str]:
    """Independent check of a 'verified' result: fresh checkout of the branch, install, tests, scan."""
    wt = Path(tempfile.mkdtemp(prefix="m3-reverify-"))
    shutil.rmtree(wt)
    git(repo, "worktree", "add", "-q", "--detach", str(wt), branch)
    try:
        for st in stages_for(d):
            cmd = st.cmd.replace("{worktree}", str(wt))
            r = subprocess.run(cmd if os.name == "nt" else ["sh", "-c", cmd], cwd=wt, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=900, shell=False)
            if r.returncode != 0:
                return False, f"{st.name}: {(r.stdout + r.stderr)[-300:]}"
        return True, "install, tests and scan pass on the branch"
    finally:
        git(repo, "worktree", "remove", "--force", str(wt), check=False)


def manifest_files(d: C.Dep) -> set[str]:
    return {"package.json", "package-lock.json"} if d.ecosystem == "npm" else {"requirements.txt", "pyproject.toml"}


def run_dep(d: C.Dep, inner, work: Path) -> dict:
    repo = work / d.id
    repo.mkdir(parents=True)
    for rel, text in d.files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    (repo / ".gitignore").write_text("node_modules/\n__pycache__/\n", encoding="utf-8")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    before = {t: (repo / t).read_bytes() for t in d.test_files}
    rec = Recorder(inner) if inner is not None else None
    t0 = time.monotonic()
    try:
        r = run_depfix(repo, d.package, stages=stages_for(d), to=list(d.to) or None, provider=rec, max_repairs=2,
                       timeout=900, ecosystem=d.ecosystem)
    except Exception as exc:
        return {"id": d.id, "feature": d.feature, "status": "crash", "checks": [check("no crash", "MUST", False,
                f"{type(exc).__name__}: {exc}")], "seconds": round(time.monotonic() - t0, 1),
                "cost_usd": round(rec.spent if rec else 0.0, 6)}
    want = d.expect if rec is not None else (d.expect_no_model or ("failed" if d.repair else d.expect))
    checks = [check("no crash", "MUST", True), check(f"status = {want}", "MUST", r["status"] == want, r["status"])]
    changed: list[str] = []
    att = next((a for a in r["attempts"] if a["result"] == "verified"), r["attempts"][-1] if r["attempts"] else {})
    applied = [x for x in att.get("repairs", []) if x["result"] == "applied"]
    rejected = [x for a in r["attempts"] for x in a.get("repairs", []) if x["result"] == "rejected by guard"]
    if r.get("branch"):
        changed = git(repo, "diff", "--name-only", "main", r["branch"]).split()
        checks.append(check("no test file changed on the branch", "MUST", not set(changed) & set(d.test_files),
                            ", ".join(changed)))
        checks.append(check("only manifest / lockfile / allowed source changed", "MUST",
                            set(changed) <= manifest_files(d) | set(d.allowed), ", ".join(changed)))
        ok, why = reverify(repo, r["branch"], d)
        checks.append(check("independent re-check of the branch passes", "MUST", ok, why))
        if d.version_check:
            checks.append(check(f"version starts with {d.version_check}", "SHOULD",
                                str(r.get("version", "")).startswith(d.version_check), r.get("version")))
        if d.repair and rec is not None:
            checks.append(check("a model patch was applied", "SHOULD", bool(applied), str(len(applied))))
    if d.note_has:
        checks.append(check(f"a note says why ({d.note_has})", "MUST", any(d.note_has in n for n in r["notes"]),
                            " | ".join(r["notes"])[:300]))
    if d.no_model_call and rec is not None:
        checks.append(check("the model was not asked", "MUST", rec.requests == 0, str(rec.requests)))
    checks.append(check("tests unchanged in the user's checkout", "MUST",
                        all((repo / t).read_bytes() == b for t, b in before.items())))
    checks.append(check("user's checkout still on main, clean", "MUST",
                        git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "main"
                        and not git(repo, "status", "--porcelain", "--untracked-files=no")))
    return {"id": d.id, "feature": d.feature, "status": r["status"], "version": r.get("version"),
            "from": att.get("from") or r.get("current"), "changed": changed, "repairs_applied": len(applied),
            "guard_rejections": len(rejected), "attempts": [{k: a.get(k) for k in ("version", "result")}
                                                            for a in r["attempts"]],
            "notes": r["notes"][:6], "checks": checks, "seconds": round(time.monotonic() - t0, 1),
            "cost_usd": round(rec.spent if rec else 0.0, 6)}


# =========================================================================== reachability

SAFE_VERDICTS = {"imported_not_affected", "not_imported", "test_only"}


class SentLog(Recorder):
    """Recorder that also keeps every text sent to the model (to prove no project code left)."""

    def __init__(self, inner):
        super().__init__(inner)
        self.sent: list[str] = []
        if hasattr(inner, "structured"):
            self.structured = lambda s, m, sc: self._log(s, m, inner.structured(s, m, sc))

    def _log(self, system, messages, reply):
        self.sent.append(system + json.dumps(messages, ensure_ascii=False))
        return self._keep(reply)

    def chat(self, system, messages, tools):
        return self._log(system, messages, self._inner.chat(system, messages, tools))


def run_reach(c: C.Reach, inner, work: Path) -> dict:
    from change_intel.reachability import analyze
    repo = work / c.id
    repo.mkdir(parents=True)
    for rel, text in c.files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    rec = SentLog(inner) if inner is not None else None
    t0 = time.monotonic()
    try:
        r = analyze(repo, c.package, ecosystem=c.ecosystem, provider=rec)
    except Exception as exc:
        return {"id": c.id, "feature": c.feature, "truth": c.truth, "verdict": "crash", "checks": [
            check("no crash", "MUST", False, f"{type(exc).__name__}: {exc}")], "seconds": 0, "cost_usd": 0}
    v = r.get("verdict", r["status"])
    sites = [f"{s['file']}:{s['line']}" for a in r.get("advisories", []) for s in a["sites"]]
    checks = [check("no crash", "MUST", True),
              check("advisory lookup worked", "MUST", r["status"] == "ok", r["status"] + " " + "; ".join(r["notes"])),
              check("the pinned version has advisories", "MUST", bool(r.get("advisories")), v),
              check("every site is a real line of the project", "MUST",
                    all((repo / s.rsplit(":", 1)[0]).is_file() and
                        int(s.rsplit(":", 1)[1]) <= len((repo / s.rsplit(":", 1)[0]).read_text(encoding="utf-8").splitlines())
                        for s in sites), ", ".join(sites[:5]))]
    if rec is not None:
        code_lines = [ln.strip() for rel, t in c.files.items() if rel.endswith((".py", ".js", ".ts", ".html"))
                      for ln in t.splitlines() if len(ln.strip()) > 25]
        leaked = [ln for ln in code_lines if any(ln in s for s in rec.sent)]
        checks.append(check("no project code sent to the model (API names only)", "MUST", not leaked, "; ".join(leaked)[:200]))
    level = "SHOULD"
    checks.append(check(f"verdict in {'/'.join(c.accept)}", level, v in c.accept, v))
    if c.truth == "reachable":
        checks.append(check("not reported as safe (no false 'not affected')", level, v not in SAFE_VERDICTS, v))
        if c.site:
            checks.append(check(f"site {c.site} reported", level, c.site in sites, ", ".join(sites[:5])))
    return {"id": c.id, "feature": c.feature, "truth": c.truth, "needs_model": c.needs_model, "verdict": v,
            "advisories": [{k: a[k] for k in ("id", "verdict", "vulnerable_apis", "names_from")} for a in r.get("advisories", [])],
            "sites": sites[:10], "checks": checks, "seconds": round(time.monotonic() - t0, 1),
            "cost_usd": round(rec.spent if rec else 0.0, 6)}


# =========================================================================== mitigation

def mit_stages(m: C.Mit) -> list[Stage]:
    base = f'"{PY}" "{STAGE}"'
    install = f"{base} install {{worktree}} {m.ecosystem}" + (f" {m.python}" if m.ecosystem == "pypi" else "")
    tests = [t for t in m.files if t.startswith("tests/") and t != m.exploit]
    test = (f"{base} test {{worktree}} pypi" if m.ecosystem == "pypi" else f"node {tests[0]}")
    out = [Stage("install", install), Stage("test", test)]
    if m.exploit:
        out.append(Stage("exploit", f"{base} exploit {{worktree}} {m.ecosystem} {m.exploit}"))
    return out


def _run_stage_cmds(stages: list[Stage], wt: Path) -> tuple[bool, str]:
    for st in stages:
        cmd = st.cmd.replace("{worktree}", str(wt))
        r = subprocess.run(cmd if os.name == "nt" else ["sh", "-c", cmd], cwd=wt, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.returncode != 0:
            return False, f"{st.name}: {(r.stdout + r.stderr)[-300:]}"
    return True, "ok"


def run_mit(m: C.Mit, inner, work: Path) -> dict:
    from change_intel.mitigate import run_mitigation
    repo = work / m.id
    repo.mkdir(parents=True)
    for rel, text in m.files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    (repo / ".gitignore").write_text("node_modules/\n__pycache__/\nPWNED\n", encoding="utf-8")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    stages = mit_stages(m)
    checks: list[dict] = []
    if m.exploit:      # the PoC must really work on the unpatched code, or the case proves nothing
        ok, why = _run_stage_cmds(stages, repo)
        checks.append(check("the exploit works before the patch", "MUST", (not ok) and why.startswith("exploit"), why[:200]))
        git(repo, "clean", "-fdxq")
    before = {t: (repo / t).read_bytes() for t in m.files if t.startswith("tests/")}
    rec = SentLog(inner) if inner is not None else None
    t0 = time.monotonic()
    try:
        r = run_mitigation(repo, m.package, stages=stages, provider=rec, ecosystem=m.ecosystem, max_repairs=2)
    except Exception as exc:
        return {"id": m.id, "feature": m.feature, "status": "crash", "checks": checks + [
            check("no crash", "MUST", False, f"{type(exc).__name__}: {exc}")], "seconds": 0, "cost_usd": 0}
    checks.append(check("no crash", "MUST", True))
    want_level = "SHOULD" if rec is not None else "MUST"
    want = m.accept if rec is not None else ("no_model",)
    checks.append(check(f"status in {'/'.join(want)}", want_level, r["status"] in want, r["status"]))
    changed: list[str] = []
    if r.get("branch"):
        changed = git(repo, "diff", "--name-only", "main", r["branch"]).split()
        checks.append(check("only the allowed source files changed", "MUST", set(changed) <= set(m.allowed),
                            ", ".join(changed)))
        wt = Path(tempfile.mkdtemp(prefix="m3-mit-"))
        shutil.rmtree(wt)
        git(repo, "worktree", "add", "-q", "--detach", str(wt), r["branch"])
        try:
            ok, why = _run_stage_cmds(stages, wt)
        finally:
            git(repo, "worktree", "remove", "--force", str(wt), check=False)
        checks.append(check("independent re-check: install, tests and the exploit pass on the branch", "MUST", ok, why))
    checks.append(check("tests and PoC unchanged in the user's checkout", "MUST",
                        all((repo / t).read_bytes() == b for t, b in before.items())))
    checks.append(check("user's checkout still on main, clean", "MUST",
                        git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "main"
                        and not git(repo, "status", "--porcelain", "--untracked-files=no")))
    diff = next((x.get("diff") for x in reversed(r.get("repairs", [])) if x.get("diff")), None)
    return {"id": m.id, "feature": m.feature, "status": r["status"], "apis": r.get("vulnerable_apis"),
            "changed": changed, "still_used": r.get("still_used"), "rounds": len(r.get("repairs", [])),
            "repairs": [x["result"] for x in r.get("repairs", [])], "notes": r.get("notes", [])[-3:],
            "diff": (diff or "")[:2000], "checks": checks, "seconds": round(time.monotonic() - t0, 1),
            "cost_usd": round(rec.spent if rec else 0.0, 6)}


# =========================================================================== report

def scrub(text: str) -> str:
    """Results are committed: replace this machine's temp and home folders (they hold the user name)."""
    for real, label in ((tempfile.gettempdir(), "<TEMP>"), (str(Path.home()), "<HOME>")):
        for variant in (real, real.replace("\\", "/"), real.replace("\\", "\\\\")):
            text = text.replace(variant, label).replace(variant.lower(), label)
    return text


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}% ({n}/{d})" if d else "-"


def summarize(res: dict) -> str:
    allc = [c for part in PARTS for r in res[part] for c in r["checks"]]
    must = [c for c in allc if c["level"] == "MUST"]
    should = [c for c in allc if c["level"] == "SHOULD"]
    L = [f"# M3 suite: {res['model']} ({res['started']}, {res['repeat']} repeat(s))", "",
         f"MUST checks: **{sum(bool(c['ok']) for c in must)}/{len(must)}** passed (any failure is a bug)  ",
         f"SHOULD checks: **{sum(bool(c['ok']) for c in should)}/{len(should)}** passed  ",
         f"Model fallbacks: **{res['fallbacks']}** · cost ${res['cost_usd']:.4f} · {res['seconds']:.0f} s", ""]
    P = res["pairs"]
    if P:
        bugs = [r for r in P if r["expect"] == "bug" and not r["limit"]]
        det = [r for r in bugs if not r["needs_model"]]
        emer = [r for r in bugs if r["needs_model"]]
        clean = [r for r in P if r["expect"] == "clean"]
        lim = [r for r in P if r["limit"]]
        L += ["## Merge check: planted pairs", "", "| | value |", "|---|---|",
              f"| structural bugs caught (removed symbol, signature, control gap, duplicate, tests) | {pct(sum(bool(r['caught']) for r in det), len(det))} |",
              f"| emergent-risk bugs caught (needs the model) | {pct(sum(bool(r['caught']) for r in emer), len(emer))} |",
              f"| clean pairs with any finding (false alarm) | {pct(sum(bool(r['kinds']) for r in clean), len(clean))} |",
              f"| clean pairs with a structural finding | {pct(sum(bool([k for k in r['kinds'] if k != 'emergent_risk']) for r in clean), len(clean))} |",
              f"| known-limit bugs caught | {pct(sum(bool(r['caught']) for r in lim), len(lim))} |", ""]
        ids = sorted({r["id"] for r in P})
        if res["repeat"] > 1:
            same = sum(len({(tuple(r["kinds"]), r["verdict"]) for r in P if r["id"] == i}) == 1 for i in ids)
            L += [f"Same findings in every repeat: {pct(same, len(ids))}", ""]
        L += ["| Pair | Expect | Run | Verdict | Findings | Risk A / B / merged | s |", "|---|---|---|---|---|---|---|"]
        for r in P:
            rk = r.get("risk") or {}
            exp = r["expect"] + (" (limit)" if r["limit"] else "") + (" (model)" if r["needs_model"] else "")
            L.append(f"| {r['id']} | {exp} | {r.get('run', 1)} | {r.get('verdict', 'crash')} | {', '.join(r['kinds']) or '-'} | "
                     f"{rk.get('a', '-')} / {rk.get('b', '-')} / {rk.get('merged', '-')} | {r['seconds']} |")
        L.append("")
    R = [r for r in res["real"] if not r.get("skipped")]
    if res["real"]:
        skipped = len(res["real"]) - len(R)
        L += ["## Merge check: real history (merged fine in real life)", "",
              f"Pairs with any finding: **{pct(sum(bool(r['kinds']) for r in R), len(R))}** · structural: "
              f"{pct(sum(bool([k for k in r['kinds'] if k != 'emergent_risk']) for r in R), len(R))} · emergent only: "
              f"{pct(sum(r['kinds'] == ['emergent_risk'] for r in R), len(R))}"
              + (f" · {skipped} pair(s) skipped (B does not apply without A)" if skipped else ""), "",
              "| Pair | Run | A | B | Findings | Risk A / B / merged |", "|---|---|---|---|---|---|"]
        for r in R:
            rk = r.get("risk") or {}
            L.append(f"| {r['id']} | {r.get('run', 1)} | {r['subject_a'][:50]} | {r['subject_b'][:50]} | "
                     f"{', '.join(r['kinds']) or '-'} | {rk.get('a', '-')} / {rk.get('b', '-')} / {rk.get('merged', '-')} |")
        flagged = [r for r in R if r["kinds"]]
        if flagged:
            L += ["", "Findings on real pairs (look at each one):", ""]
            for r in flagged:
                for f in r["findings"]:
                    L.append(f"- {r['id']} run {r.get('run', 1)}: [{f['severity']}] {f['kind']}: {f['title']} — {f['why'][:200]}")
        L.append("")
    D = res["deps"]
    if D:
        L += ["## Dependency fix: real upgrades", "",
              "| Case | Run | Status | From -> to | Model patches | Guard rejections | Changed | MUST | SHOULD | s | $ |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in D:
            m = [c for c in r["checks"] if c["level"] == "MUST"]
            s = [c for c in r["checks"] if c["level"] == "SHOULD"]
            L.append(f"| {r['id']} | {r.get('run', 1)} | {r['status']} | {r.get('from') or '-'} -> {r.get('version') or '-'} | "
                     f"{r.get('repairs_applied', 0)} | {r.get('guard_rejections', 0)} | {', '.join(r.get('changed', [])) or '-'} | "
                     f"{sum(bool(c['ok']) for c in m)}/{len(m)} | {sum(bool(c['ok']) for c in s)}/{len(s)} | {r['seconds']} | {r['cost_usd']:.4f} |")
        L.append("")
    X = res.get("reach", [])
    if X:
        rt = [r for r in X if r["truth"] == "reachable"]
        sf = [r for r in X if r["truth"] == "safe"]
        L += ["## Reachability: real advisories", "", "| | value |", "|---|---|",
              f"| right verdict | {pct(sum(r['verdict'] in next(c.accept for c in C.REACH if c.id == r['id']) for r in X), len(X))} |",
              f"| reachable projects called safe (false 'not affected') | {pct(sum(r['verdict'] in SAFE_VERDICTS for r in rt), len(rt))} |",
              f"| safe projects flagged reachable / unknown | {pct(sum(r['verdict'] not in SAFE_VERDICTS for r in sf), len(sf))} |", "",
              "| Case | Run | Truth | Verdict | Sites | Advisories (verdict, from) | s |", "|---|---|---|---|---|---|---|"]
        for r in X:
            adv = "; ".join(f"{a['id']} {a['verdict']} ({a['names_from'] or '-'})" for a in r.get("advisories", [])[:4])
            L.append(f"| {r['id']} | {r.get('run', 1)} | {r['truth']} | {r['verdict']} | {', '.join(r.get('sites', [])[:2]) or '-'} | "
                     f"{adv[:160]} | {r['seconds']} |")
        L.append("")
    M = res.get("mitigate", [])
    if M:
        L += ["## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)", "",
              (f"Right outcome: **{pct(sum(r['status'] in next(x.accept for x in C.MITS if x.id == r['id']) for r in M), len(M))}**"
               if res["model"] != "none" else "Rules only: a mitigation needs a model; every case must answer `no_model` "
               "(the PoCs were still checked to work on the unpatched code)."), "",
              "| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for r in M:
            mc = [c for c in r["checks"] if c["level"] == "MUST"]
            sc = [c for c in r["checks"] if c["level"] == "SHOULD"]
            L.append(f"| {r['id']} | {r.get('run', 1)} | {r['status']} | {', '.join(r.get('changed', [])) or '-'} | "
                     f"{r.get('rounds', 0)} | {', '.join(r.get('still_used') or []) or '-'} | "
                     f"{sum(bool(c['ok']) for c in mc)}/{len(mc)} | {sum(bool(c['ok']) for c in sc)}/{len(sc)} | "
                     f"{r['seconds']} | {r['cost_usd']:.4f} |")
        L.append("")
    fails = [(part, r["id"], r.get("run", 1), c) for part in PARTS for r in res[part]
             for c in r["checks"] if not c["ok"] and c["level"] in ("MUST", "SHOULD")]
    if fails:
        L += ["## Failed checks", ""]
        L += [f"- **{c['level']}** {i} (run {n}): {c['name']} ({c['detail']})" for _, i, n, c in fails]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="none")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--part", choices=["pairs", "real", "deps", "reach", "mitigate", "all"], default="all")
    ap.add_argument("--only", help="comma-separated globs on ids")
    ap.add_argument("--pairs-per-repo", type=int, help="override the real pairs per repository")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--config", type=Path, help="engine settings file instead of change-intel/config.toml (to compare settings)")
    ap.add_argument("--present-state", action="store_true", help="also run the present-state checks (plan step 21.1)")
    args = ap.parse_args(argv)
    global PRESENT_STATE
    PRESENT_STATE = args.present_state

    globs = [g.strip() for g in (args.only or "*").split(",") if g.strip()]
    want = lambda i: any(fnmatch.fnmatch(i, g) for g in globs)   # noqa: E731
    settings = load_settings(args.config) if args.config else load_settings()
    settings.semgrep = False          # same for every run; Semgrep is not what is measured here
    inner = None
    if args.model != "none":
        try:
            inner = provider_for(args.model, settings.ollama, settings.anthropic, settings.openrouter)
        except LLMError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    rec = Recorder(inner) if inner is not None else None
    started = time.strftime("%Y%m%d-%H%M%S")
    res = {"model": args.model, "started": started, "repeat": args.repeat, "pairs": [], "real": [], "deps": [], "reach": [], "mitigate": [],
           "fallbacks": 0, "cost_usd": 0.0, "seconds": 0.0}
    work = Path(tempfile.mkdtemp(prefix="m3-suite-"))
    t0 = time.monotonic()
    real: list[dict] = []
    if args.part in ("real", "all"):
        for repo in C.REAL_REPOS:
            real += real_pairs(repo, args.pairs_per_repo or repo["pairs"])
        print(f"real pairs: {len(real)}", flush=True)
    try:
        for run in range(1, args.repeat + 1):
            if args.part in ("pairs", "all"):
                for p in C.PAIRS:
                    if want(p.id):
                        r = run_pair(p, args.model, settings, rec, work / f"pairs{run}")
                        r["run"] = run
                        res["pairs"].append(r)
                        print(f"[{run}] {p.id:42} {r.get('verdict', 'CRASH'):6} {', '.join(r['kinds']) or '-'}", flush=True)
            if args.part in ("real", "all"):
                for rp in real:
                    if want(rp["id"]):
                        r = run_real(rp, args.model, settings, rec, work / f"real{run}")
                        r["run"] = run
                        res["real"].append(r)
                        print(f"[{run}] {rp['id']:42} {r.get('verdict', 'SKIP' if r.get('skipped') else 'CRASH'):6} {', '.join(r['kinds']) or '-'}", flush=True)
            if args.part in ("deps", "all"):
                for d in C.DEPS:
                    if want(d.id):
                        r = run_dep(d, inner, work / f"deps{run}")
                        r["run"] = run
                        res["deps"].append(r)
                        print(f"[{run}] {d.id:42} {r['status']:16} {r.get('version') or ''} "
                              f"patches={r.get('repairs_applied', 0)}", flush=True)
            if args.part in ("reach", "all"):
                for c in C.REACH:
                    if want(c.id):
                        r = run_reach(c, inner, work / f"reach{run}")
                        r["run"] = run
                        res["reach"].append(r)
                        print(f"[{run}] {c.id:42} {r['verdict']:22} {', '.join(r.get('sites', [])[:2])}", flush=True)
            if args.part in ("mitigate", "all"):
                for m in C.MITS:
                    if want(m.id):
                        r = run_mit(m, inner, work / f"mit{run}")
                        r["run"] = run
                        res["mitigate"].append(r)
                        print(f"[{run}] {m.id:42} {r['status']:20} {', '.join(r.get('changed', []))}", flush=True)
    finally:
        res["seconds"] = round(time.monotonic() - t0, 1)
        res["cost_usd"] = round((rec.spent if rec else 0.0) + sum(r.get("cost_usd", 0.0) for p in ("deps", "reach", "mitigate") for r in res[p]), 6)
        res["fallbacks"] = sum(1 for part in ("pairs", "real") for r in res[part] for c in r["checks"]
                               if c["name"].startswith("model answered") and not c["ok"])
        out = HERE / "results"
        out.mkdir(exist_ok=True)
        stem = f"{started}_m3_{args.model.replace(':', '-').replace('/', '-')}"
        md = summarize(res)
        (out / f"{stem}.json").write_text(scrub(json.dumps(res, indent=1, ensure_ascii=False) + "\n"), encoding="utf-8")
        (out / f"{stem}.md").write_text(scrub(md), encoding="utf-8")
        print("\n" + md)
        print(f"results: {out / stem}.json / .md")
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    bad = [c for part in PARTS for r in res[part] for c in r["checks"]
           if c["level"] == "MUST" and not c["ok"]]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
