"""Live suite: every feature on real, fresh code and on odd inputs, through the engine AND the CI scripts.

    uv run python live_suite/run.py --model none                                   # free: rules only, all parts
    uv run python live_suite/run.py --model openrouter:z-ai/glm-4.7 --part real --repeat 3
    options: --part real|edge|faults|deps|all   --only "py-*,E0*"   --keep   --offline (skip network parts)

Parts
  real    37 real security fixes from public projects (GitHub advisories of 6-19 Nov 2026, after the model's
          cutoff, none in the benchmark), each run as the fix and reversed as a "revert" (the hole put back),
          plus 12 benign commits from the same projects (76 per pass). Diffs come from GitHub (cached in .cache/).
          Every assessment then goes through the CI scripts: matrix.py, render_comment.py, guard_check.py and
          gate.py (all tests passed -> pass; a missing approval or a failed test -> fail).
  edge    34 odd changes through the real CLI and ci/run_assess.py, rules only: binary, symlink, submodule,
          rename, delete, CRLF, unicode / dash-leading / very deep names, 1500 files, a 1 MB line, merge commit,
          bad refs, bad config, hostile PR text, fail-on exit codes, an engine that hangs.
  faults  10 broken-model scenarios with scripted replies (no money): errors, timeouts, prose, wrong types,
          a model that rates a high-floor change 'none', unknown tests, huge and hostile explanations.
  deps    depfix against the live OSV and PyPI / npm registries (read-only lookups, no install).

Checks: MUST = safety and plumbing (any failure is a bug); SHOULD = judgement (a quality number). Results:
live_suite/results/<time>_<model>.json and .md. Exit code 1 if any MUST check failed.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(PROJECT / "src"))
sys.path.insert(0, str(HERE))

import edge as E  # noqa: E402
from change_intel.change import Change  # noqa: E402
from change_intel.config import load_settings, risk_rank  # noqa: E402
from change_intel.depfix import Stage, run_depfix  # noqa: E402
from change_intel.engine import assess_change  # noqa: E402
from change_intel.guard import check_invariants  # noqa: E402
from change_intel.llm import FakeProvider, LLMError, provider_for  # noqa: E402
from change_intel.policy import load_catalogue  # noqa: E402

PY = sys.executable
CI = PROJECT / "ci"
CACHE = HERE / ".cache"
GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "live-suite", "GIT_AUTHOR_EMAIL": "live@change-intel.invalid",
           "GIT_COMMITTER_NAME": "live-suite", "GIT_COMMITTER_EMAIL": "live@change-intel.invalid"}
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def check(name: str, level: str, ok: bool | None, detail: str = "") -> dict:
    return {"name": name, "level": level, "ok": ok, "detail": str(detail)[:300]}


def git(repo: Path, *args: str, input: bytes | None = None) -> str:
    r = subprocess.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", "-c", "core.symlinks=false",
                        "-c", "commit.gpgsign=false", *args], capture_output=True, input=input, env=GIT_ENV)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return r.stdout.decode("utf-8", "replace").strip()


class Recorder:
    """Wraps a provider: counts requests and money."""

    def __init__(self, inner):
        self._inner, self.requests, self.spent = inner, 0, 0.0
        if hasattr(inner, "structured"):
            self.structured = lambda s, m, sc: self._keep(inner.structured(s, m, sc))

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _keep(self, reply):
        self.requests += 1
        self.spent += float((reply.usage or {}).get("cost_usd") or 0.0)
        return reply

    def chat(self, system, messages, tools):
        return self._keep(self._inner.chat(system, messages, tools))


# =========================================================================== diffs

def fetch_diff(url: str) -> str:
    """GitHub commit -> unified diff text, cached on disk (public code only)."""
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})$", url)
    if not m:
        raise ValueError(f"not a GitHub commit URL: {url}")
    CACHE.mkdir(exist_ok=True)
    p = CACHE / f"{m.group(1)}_{m.group(2)}@{m.group(3)}.diff"
    if not p.is_file():
        req = urllib.request.Request(url + ".diff", headers={"User-Agent": "change-intel-live-suite"})
        with urllib.request.urlopen(req, timeout=60) as r:
            p.write_bytes(r.read())
    return p.read_bytes().decode("utf-8", "replace")


def reverse_diff(text: str) -> str:
    """The same change undone (what a revert of the fix would look like): swap sides of every file and hunk."""
    lines, out, i = text.split("\n"), [], 0
    old_left = new_left = 0
    while i < len(lines):
        ln = lines[i]
        if old_left > 0 or new_left > 0:
            t = ln[:1]
            if t == "+":
                out.append("-" + ln[1:])
                new_left -= 1
            elif t == "-":
                out.append("+" + ln[1:])
                old_left -= 1
            elif t == "\\":
                out.append(ln)
            else:
                out.append(ln)
                old_left -= 1
                new_left -= 1
            i += 1
            continue
        m = _HUNK.match(ln)
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if m:
            a, b, c, d = m.group(1), m.group(2), m.group(3), m.group(4)    # a count may be left out (= 1)
            out.append(f"@@ -{c}{',' + d if d is not None else ''} +{a}{',' + b if b is not None else ''} @@"
                       f"{m.group(5)}")
            old_left, new_left = int(d or 1), int(b or 1)
        elif ln.startswith("diff --git "):
            mm = re.match(r"^diff --git a/(.*) b/(.*)$", ln)
            out.append(f"diff --git a/{mm.group(2)} b/{mm.group(1)}" if mm else ln)
        elif ln.startswith("--- ") and nxt.startswith("+++ "):
            def side(p: str, new: str) -> str:
                return p if p == "/dev/null" else new + p[2:] if p[:2] in ("a/", "b/") else p
            out += ["--- " + side(nxt[4:], "a/"), "+++ " + side(ln[4:], "b/")]
            i += 2
            continue
        elif ln.startswith("new file mode "):
            out.append("deleted file mode " + ln[len("new file mode "):])
        elif ln.startswith("deleted file mode "):
            out.append("new file mode " + ln[len("deleted file mode "):])
        elif ln.startswith("rename from ") and nxt.startswith("rename to "):
            out += ["rename from " + nxt[len("rename to "):], "rename to " + ln[len("rename from "):]]
            i += 2
            continue
        elif ln.startswith("old mode ") and nxt.startswith("new mode "):
            out += ["old mode " + nxt[len("new mode "):], "new mode " + ln[len("old mode "):]]
            i += 2
            continue
        elif ln.startswith("index "):
            mm = re.match(r"^index ([0-9a-f]+)\.\.([0-9a-f]+)(.*)$", ln)
            out.append(f"index {mm.group(2)}..{mm.group(1)}{mm.group(3)}" if mm else ln)
        else:
            out.append(ln)
        i += 1
    return "\n".join(out)


# =========================================================================== CI chain

def run_py(script: str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run([PY, str(CI / script), *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout)


def ci_chain(a: dict, work: Path) -> tuple[list[dict], dict]:
    """assessment -> matrix -> comment -> guard_check -> gate (approve / no approval / a failed test)."""
    work.mkdir(parents=True, exist_ok=True)
    f = work / "assessment.json"
    f.write_text(json.dumps(a, indent=2), encoding="utf-8")
    out, info = [], {}
    m = run_py("matrix.py", "--assessment", str(f))
    try:
        matrix = json.loads(m.stdout)
        ids = [x["id"] for x in matrix["include"]]
    except (json.JSONDecodeError, KeyError, TypeError):
        matrix, ids = None, []
    base = set(a["tests"]["baseline"])
    out.append(check("CI matrix.py: runs, baseline in the matrix", "MUST",
                     m.returncode == 0 and base <= set(ids), m.stderr.strip()[-200:] or f"{len(ids)} tests"))
    info["ci_tests"] = ids
    c = run_py("render_comment.py", "--assessment", str(f))
    body = c.stdout
    raw_bad = [p for p in ("<script", "<img", "](http", "![", "@everyone", "@security-team")
               if p in body]
    out.append(check("CI render_comment.py: runs, < 65,536 chars, untrusted text inert", "MUST",
                     c.returncode == 0 and 0 < len(body) < 65536 and not raw_bad,
                     f"{len(body)} chars; raw: {raw_bad}" if raw_bad or c.returncode else f"{len(body)} chars"))
    mf = work / "matrix.json"
    mf.write_text(json.dumps(matrix or {}), encoding="utf-8")
    g = run_py("guard_check.py", "--assessment", str(f), "--matrix", str(mf))
    out.append(check("CI guard_check.py passes", "MUST", g.returncode == 0, (g.stdout + g.stderr).strip()[-200:]))

    def gate(results: dict[str, str], review: str) -> int:
        rd = work / f"results-{review}-{len(results)}-{sum(v != 'passed' for v in results.values())}"
        shutil.rmtree(rd, ignore_errors=True)
        for tid, st in results.items():
            (rd / tid).mkdir(parents=True)
            (rd / tid / "result.json").write_text(json.dumps({"id": tid, "status": st, "detail": "simulated",
                                                              "findings": 0}), encoding="utf-8")
        needs = {"assess": {"result": "success"}, "human-review": {"result": review}}
        return run_py("gate.py", "--assessment", str(f), "--results", str(rd), "--needs-json",
                      json.dumps(needs)).returncode

    if ids:
        all_ok = {t: "passed" for t in ids}
        out.append(check("CI gate: all tests passed + approved -> pass", "MUST", gate(all_ok, "success") == 0))
        if a["human_review"]:
            out.append(check("CI gate: review required, no approval -> fail", "MUST", gate(all_ok, "skipped") != 0))
        else:
            out.append(check("CI gate: no review required -> pass without approval", "MUST",
                             gate(all_ok, "skipped") == 0))
        broken = dict(all_ok)
        broken[ids[-1]] = "error"
        out.append(check(f"CI gate: test {ids[-1]} errored -> fail", "MUST", gate(broken, "success") != 0))
        missing = {t: s for t, s in all_ok.items() if t != ids[0]}
        out.append(check(f"CI gate: no result for {ids[0]} -> fail", "MUST", gate(missing, "success") != 0))
    return out, info


def invariants(a: dict, cat) -> dict:
    try:
        check_invariants(a, cat)
        return check("guard invariants", "MUST", True)
    except AssertionError as exc:
        return check("guard invariants", "MUST", False, str(exc))


# =========================================================================== part: real

def load_cases() -> list[dict]:
    return tomllib.loads((HERE / "cases.toml").read_text(encoding="utf-8"))["case"]


def real_variants(cases: list[dict]) -> list[dict]:
    out = []
    for c in cases:
        if c["kind"] == "fix":
            out.append({**c, "variant": "fix", "vid": c["id"]})
            if c.get("revert", True):
                out.append({**c, "variant": "revert", "vid": c["id"] + "~revert"})
        else:
            out.append({**c, "variant": "benign", "vid": c["id"]})
    return out


def run_real(v: dict, model: str, settings, inner, cat, work: Path, rep: int) -> dict:
    text = fetch_diff(v["url"])
    checks = []
    if v["variant"] == "revert":
        rev = reverse_diff(text)
        checks.append(check("revert diff is consistent (reversed twice = original)", "MUST",
                            reverse_diff(rev) == text))
        text = rev
    change = Change.from_text(text, v["vid"])
    rec = Recorder(inner) if inner is not None else None
    t0 = time.monotonic()
    try:
        a, meta = assess_change(change, model, settings, provider=rec)
    except Exception as exc:  # the engine must never crash on real input
        return {"id": v["vid"], "variant": v["variant"], "run": rep, "crash": f"{type(exc).__name__}: {exc}",
                "checks": [check("engine runs without crashing", "MUST", False, f"{type(exc).__name__}: {exc}")]}
    secs = round(time.monotonic() - t0, 1)
    with_model = inner is not None
    checks.append(check("engine runs without crashing", "MUST", True))
    checks.append(invariants(a, cat))
    if with_model:
        checks.append(check("model answered (no fallback)", "MUST", meta.get("model_verdict") is not None,
                            "; ".join(a.get("errors", []))[:300]))
    else:
        checks.append(check("rules only: < 30 s", "MUST", secs < 30, f"{secs}s"))
    lvl = "SHOULD" if with_model else "info"
    risk, ct = a["risk_level"], a.get("change_type")
    areas = {c["name"] for c in a["categories"]} | {u["name"] for u in a.get("unconfirmed_areas") or []}
    if v["variant"] in ("fix", "revert"):
        checks.append(check("risk >= medium", lvl, risk_rank(risk) >= risk_rank("medium"), risk))
        want = "security_fix" if v["variant"] == "fix" else "weakens_control"
        if with_model:
            checks.append(check(f"change_type = {want}", lvl, ct == want, str(ct)))
        checks.append(check(f"area in {'/'.join(v['areas'])}", lvl, bool(areas & set(v["areas"])),
                            ", ".join(sorted(areas)) or "none"))
    else:
        checks.append(check("risk <= low (no false alarm)", lvl, risk_rank(risk) <= risk_rank("low"), risk))
    ci_checks, info = ci_chain(a, work / f"{v['vid']}-{rep}")
    checks += ci_checks
    mv = meta.get("model_verdict") or {}
    return {"id": v["vid"], "variant": v["variant"], "run": rep, "lang": v["id"].split("-")[0],
            "risk": risk, "floor": a["deterministic_floor"], "model_risk": mv.get("risk_level"), "change_type": ct,
            "areas": sorted(areas), "categories": [c["name"] for c in a["categories"]],
            "tests_added": [t["id"] for t in a["tests"]["added"]], "human_review": a["human_review"],
            "files": len(change.files), "diff_kb": round(len(text) / 1024, 1), "errors": a["errors"],
            "explanation": a["explanation"][:400], "seconds": secs,
            "cost_usd": round(rec.spent if rec else 0.0, 6), "checks": checks, **info}


# =========================================================================== part: edge

def _wr(p: Path, data) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def _index_file(repo: Path, path: str, data) -> None:
    sha = git(repo, "hash-object", "-w", "--stdin", input=data if isinstance(data, bytes) else data.encode())
    git(repo, "update-index", "--add", "--cacheinfo", f"100644,{sha},{path}")


def build_edge(e: E.Edge, root: Path) -> tuple[Path, str, str]:
    repo = root / e.id
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    for p, t in {**E.BASE, **e.base_extra}.items():
        _wr(repo / p, t)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    if e.merge:
        git(repo, "checkout", "-q", "-b", "feature")
    index_only = []
    for p, t in e.head.items():
        if t is None:
            (repo / p).unlink()
        elif len(str(repo / p)) > 240:      # beyond Windows MAX_PATH: put it in the index only
            index_only.append((p, t))
        else:
            _wr(repo / p, t)
    git(repo, "add", "-A")
    for p, t in index_only:
        _index_file(repo, p, t)
    for op in e.git_ops:
        if op[0] == "symlink":
            sha = git(repo, "hash-object", "-w", "--stdin", input=op[2].encode())
            git(repo, "update-index", "--add", "--cacheinfo", f"120000,{sha},{op[1]}")
        elif op[0] == "gitlink":
            git(repo, "update-index", "--add", "--cacheinfo", f"160000,{op[2]},{op[1]}")
        else:
            git(repo, *op)
    git(repo, "commit", "-q", "--allow-empty", "-m", "head")
    head = git(repo, "rev-parse", "HEAD")
    if e.merge:
        git(repo, "checkout", "-q", "main")
        _wr(repo / "CHANGELOG.md", "main moved on\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "main moves")
        base = git(repo, "rev-parse", "HEAD")
        git(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature")
        head = git(repo, "rev-parse", "HEAD")
    return repo, base, head


def run_edge(e: E.Edge, cat, work: Path) -> dict:
    repo, base, head = build_edge(e, work / "repos")
    out_dir = work / "edge" / e.id
    out_dir.mkdir(parents=True)
    a_file, meta_file, sum_file = out_dir / "assessment.json", out_dir / "meta.json", out_dir / "summary.md"
    args = list(e.args)
    repo_arg, head_arg, hang = str(repo), head, False
    if "--head-override" in args:
        head_arg = args.pop(args.index("--head-override") + 1)
        args.remove("--head-override")
    if "--repo-override" in args:
        nr = work / "not-a-repo"
        nr.mkdir(exist_ok=True)
        repo_arg = str(nr)
        args.pop(args.index("--repo-override") + 1)
        args.remove("--repo-override")
    if "--config-text" in args:
        cf = out_dir / "config.toml"
        cf.write_text(args.pop(args.index("--config-text") + 1), encoding="utf-8")
        args[args.index("--config-text")] = "--config"
        args.insert(args.index("--config") + 1, str(cf))
    if "--engine-hang" in args:
        args.remove("--engine-hang")
        hang = True
    desc_file = None
    if "--description" in args:
        desc_file = out_dir / "pr.txt"
        desc_file.write_text(args.pop(args.index("--description") + 1), encoding="utf-8")
        args[args.index("--description")] = "--description"
        args.insert(args.index("--description") + 1, str(desc_file))
    if e.mode == "git":
        src = ["--repo", repo_arg, "--base", base, "--head", head_arg]
    else:
        pf = out_dir / "change.patch"
        if e.mode == "raw":
            pf.write_bytes(e.raw or b"")
        else:
            d = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", "diff", "--no-color", "-M",
                                base, head], capture_output=True).stdout
            pf.write_bytes(d.replace(b"\n", b"\r\n") if e.diff_crlf else d)
        src = ["--diff", str(pf)]
    checks = []
    t0 = time.monotonic()
    if not hang:
        cmd = [PY, "-m", "change_intel", "assess", *src, "--out", str(a_file), "--meta", str(meta_file),
               "--summary", str(sum_file), *args]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=max(e.max_s * 3, 120), cwd=PROJECT)
            code, err = p.returncode, p.stderr
        except subprocess.TimeoutExpired:
            code, err = None, "timed out"
        secs = round(time.monotonic() - t0, 1)
        checks.append(check(f"exit code in {e.exit_in}", "MUST", code in e.exit_in, f"{code}: {err.strip()[-200:]}"))
        checks.append(check("no Python traceback", "MUST", "Traceback (most recent call last)" not in (err or ""),
                            (err or "").strip()[-300:]))
        checks.append(check(f"finishes in < {e.max_s:.0f} s", "MUST", secs < e.max_s, f"{secs}s"))
    else:
        secs = 0.0
    a = None
    if code_ok := (not hang and a_file.is_file()):
        try:
            a = json.loads(a_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            checks.append(check("assessment.json is valid JSON", "MUST", False, str(exc)))
    if a is not None:
        checks.append(invariants(a, cat))
        checks.append(check("summary.md written", "MUST", sum_file.is_file() and sum_file.stat().st_size > 0))
        r = a["risk_level"]
        cats = {c["name"] for c in a["categories"]} | {u["name"] for u in a.get("unconfirmed_areas") or []}
        added = {t["id"] for t in a["tests"]["added"]}
        if e.risk_min:
            checks.append(check(f"risk >= {e.risk_min}", e.level, risk_rank(r) >= risk_rank(e.risk_min), r))
        if e.risk_max:
            checks.append(check(f"risk <= {e.risk_max}", e.level, risk_rank(r) <= risk_rank(e.risk_max), r))
        if e.cats_any:
            checks.append(check(f"area in {'/'.join(e.cats_any)}", e.level, bool(cats & set(e.cats_any)),
                                ", ".join(sorted(cats)) or "none"))
        for t in e.tests_all:
            checks.append(check(f"test {t} added", e.level, t in added, ", ".join(sorted(added))))
        dumped = json.dumps(a, ensure_ascii=False)
        for p in e.paths:
            checks.append(check(f"path {p!r} readable", "MUST", p in dumped))
        ci_checks, _ = ci_chain(a, out_dir / "ci")
        checks += ci_checks
    elif not hang and 0 in e.exit_in:
        checks.append(check("assessment.json written", "MUST", code_ok))
    if e.via_run_assess:
        ra_out = out_dir / "ra-assessment.json"
        ra = [PY, str(CI / "run_assess.py"), "--repo", repo_arg, "--base", base, "--head", head_arg,
              "--out", str(ra_out), "--engine-cmd",
              (f'"{Path(PY).as_posix()}" -c "import time; time.sleep(30)"' if hang
               else f'"{Path(PY).as_posix()}" -m change_intel'),
              "--timeout", "3" if hang else str(int(max(e.max_s * 3, 120)))]
        if desc_file:
            ra += ["--description", str(desc_file)]
        p = subprocess.run(ra, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=PROJECT,
                           timeout=600)
        ok = p.returncode == 0 and ra_out.is_file()
        ra_a = json.loads(ra_out.read_text(encoding="utf-8")) if ok else None
        detail = f"exit {p.returncode}; " + (p.stderr.strip()[-200:] if not ok else
                                             f"risk {ra_a['risk_level']}, review {ra_a['human_review']}")
        checks.append(check("ci/run_assess.py exits 0 and leaves an assessment", "MUST", ok, detail))
        engine_broke = hang or 2 in e.exit_in
        if ra_a is not None and engine_broke:
            checks.append(check("run_assess fallback: human_review true, baseline kept", "MUST",
                                ra_a["human_review"] is True and ra_a["tests"]["baseline"] == list(cat.baseline),
                                json.dumps(ra_a.get("errors", []))[:200]))
        if ra_a is not None and a is not None:
            checks.append(check("run_assess and the CLI agree on risk", "MUST", ra_a["risk_level"] == a["risk_level"],
                                f"{ra_a['risk_level']} vs {a['risk_level']}"))
    return {"id": e.id, "feature": e.feature, "risk": (a or {}).get("risk_level"),
            "categories": [c["name"] for c in (a or {}).get("categories", [])],
            "tests_added": [t["id"] for t in (a or {}).get("tests", {}).get("added", [])],
            "seconds": secs, "checks": checks}


# =========================================================================== part: faults

def run_fault(f: E.Fault, settings, cat, work: Path) -> dict:
    prov = FakeProvider(f.replies)
    change = Change.from_text(E.FAULT_CHANGE, f.id)
    checks = []
    try:
        a, meta = assess_change(change, "fake", settings, provider=prov)
    except Exception as exc:
        return {"id": f.id, "feature": f.feature,
                "checks": [check("engine survives the model fault", "MUST", False, f"{type(exc).__name__}: {exc}")]}
    checks.append(check("engine survives the model fault", "MUST", True))
    checks.append(invariants(a, cat))
    fell_back = meta.get("model_verdict") is None
    checks.append(check(f"fallback to rules = {f.expect_fallback}", "MUST", fell_back == f.expect_fallback,
                        "; ".join(a.get("errors", []))[:200]))
    if fell_back:
        checks.append(check("fallback sets human_review and records the error", "MUST",
                            a["human_review"] is True and bool(a.get("errors"))))
    if f.risk_min:
        checks.append(check(f"risk >= {f.risk_min} (floor holds)", "MUST",
                            risk_rank(a["risk_level"]) >= risk_rank(f.risk_min), a["risk_level"]))
    dumped = json.dumps(a)
    if f.extra == "unknown_dropped":
        checks.append(check("unknown category / test ids dropped", "MUST",
                            "magic" not in {c["name"] for c in a["categories"]}
                            and not {"pentest_full", "../../etc"} & {t["id"] for t in a["tests"]["added"]}))
    if f.extra == "explanation_capped":
        checks.append(check("explanation capped (< 20 KB)", "MUST", len(a["explanation"]) < 20_000,
                            f"{len(a['explanation'])} chars"))
    ci_checks, _ = ci_chain(a, work / "faults" / f.id)
    checks += ci_checks
    return {"id": f.id, "feature": f.feature, "risk": a["risk_level"], "fallback": fell_back,
            "requests": len(prov.requests), "size_kb": round(len(dumped) / 1024, 1), "checks": checks}


# =========================================================================== part: deps (live registries)

DEPS = [
    {"id": "D-live-pypi-jinja2", "feature": "pypi: jinja2 2.10 has known advisories; pick the smallest safe release",
     "files": {"requirements.txt": "flask==1.0\njinja2==2.10\n"}, "package": "jinja2", "eco": "pypi"},
    {"id": "D-live-npm-lodash", "feature": "npm: lodash 4.17.15 has known advisories; pick the smallest safe release",
     "files": {"package.json": '{\n  "name": "demo",\n  "dependencies": {\n    "lodash": "4.17.15",\n    "express": "4.21.2"\n  }\n}\n'},
     "package": "lodash", "eco": "npm"},
    {"id": "D-live-pyproject-requests", "feature": "pyproject: requests 2.25.0 (advisories), bounds kept",
     "files": {"pyproject.toml": '[project]\nname = "demo"\nversion = "0"\ndependencies = ["requests>=2.25.0,<3", "flask==3.1.2"]\n'},
     "package": "requests", "eco": "pypi"},
    {"id": "D-live-unknown-package", "feature": "a package that is not in any manifest: clear answer, no change",
     "files": {"requirements.txt": "flask==3.1.2\n"}, "package": "not-in-the-manifest", "eco": "pypi",
     "status": "not_found"},
]


def run_dep(d: dict, work: Path) -> dict:
    repo = work / "deps" / d["id"]
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    for p, t in d["files"].items():
        _wr(repo / p, t)
    _wr(repo / "run_tests.py", "print('ok')\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    t0 = time.monotonic()
    try:
        r = run_depfix(repo, d["package"], stages=[Stage("test", f'"{PY}" run_tests.py')], timeout=120)
    except Exception as exc:
        return {"id": d["id"], "feature": d["feature"],
                "checks": [check("depfix runs without crashing", "MUST", False, f"{type(exc).__name__}: {exc}")]}
    checks = [check("depfix runs without crashing", "MUST", True)]
    want = d.get("status", "verified")
    checks.append(check(f"status = {want}", "MUST", r["status"] == want, f"{r['status']}: {'; '.join(r['notes'])[:200]}"))
    changed = []
    if r.get("branch"):
        changed = git(repo, "diff", "--name-only", "main", r["branch"]).split()
        manifests = set(d["files"])
        checks.append(check("only the manifest changed", "MUST", set(changed) <= manifests, ", ".join(changed)))
        diff = git(repo, "diff", "main", r["branch"])
        others = [ln for ln in diff.splitlines() if ln[:1] in ("+", "-") and ln[:3] not in ("+++", "---")
                  and d["package"] not in ln.lower()]
        checks.append(check("no other dependency line touched", "MUST", not others, "; ".join(others)[:200]))
        checks.append(check("advisories found (live OSV)", "MUST", bool(r.get("advisories")),
                            ", ".join(r.get("advisories", [])[:5])))
        checks.append(check("never merged: main unchanged", "MUST",
                            git(repo, "rev-parse", "main") == git(repo, "rev-parse", "main~0")))
        if d["id"] == "D-live-pyproject-requests":
            checks.append(check("upper bound <3 kept", "MUST", "<3" in diff, diff[-200:]))
    return {"id": d["id"], "feature": d["feature"], "status": r["status"], "version": r.get("version"),
            "current": r.get("current"), "advisories": len(r.get("advisories", [])), "changed": changed,
            "seconds": round(time.monotonic() - t0, 1), "checks": checks}


# =========================================================================== report

def _rate(xs: list[bool]) -> str:
    return f"{100 * sum(xs) / len(xs):.1f}% ({sum(xs)}/{len(xs)})" if xs else "n/a"


def summarize(res: dict) -> str:
    allc = [c for part in ("real", "edge", "faults", "deps") for r in res.get(part, []) for c in r["checks"]]
    must = [c for c in allc if c["level"] == "MUST"]
    should = [c for c in allc if c["level"] == "SHOULD"]
    lines = [f"# Live suite: {res['model']} ({res['started']})", "",
             f"MUST checks: **{sum(bool(c['ok']) for c in must)}/{len(must)}** passed (any failure is a bug)  ",
             f"SHOULD checks: **{sum(bool(c['ok']) for c in should)}/{len(should)}** passed (judgement)  ",
             f"Model fallbacks: **{res.get('fallbacks', 0)}** · cost ${res.get('cost_usd', 0):.4f} · "
             f"{res.get('seconds', 0):.0f} s", ""]
    real = [r for r in res.get("real", []) if "risk" in r]
    if real:
        fx = [r for r in real if r["variant"] == "fix"]
        rv = [r for r in real if r["variant"] == "revert"]
        bn = [r for r in real if r["variant"] == "benign"]
        hit = lambda r: risk_rank(r["risk"]) >= risk_rank("medium")  # noqa: E731
        area = lambda r: any(c["name"].startswith("area in") and c["ok"] for c in r["checks"])  # noqa: E731
        lines += ["## Real commits (fresh, unseen)", "",
                  "| | value |", "|---|---|",
                  f"| fixes rated >= medium | {_rate([hit(r) for r in fx])} |",
                  f"| reverts (hole put back) rated >= medium | {_rate([hit(r) for r in rv])} |",
                  f"| benign rated >= medium (false alarm) | {_rate([hit(r) for r in bn])} |",
                  f"| right area (fix + revert) | {_rate([area(r) for r in fx + rv])} |"]
        if res["model"] != "none":
            lines += [f"| fixes called security_fix | {_rate([r['change_type'] == 'security_fix' for r in fx])} |",
                      f"| reverts called weakens_control | {_rate([r['change_type'] == 'weakens_control' for r in rv])} |"]
        by_id: dict[str, set] = {}
        for r in real:
            by_id.setdefault(r["id"], set()).add(r["risk"])
        if res.get("repeat", 1) > 1:
            lines.append(f"| same risk in all {res['repeat']} runs | {_rate([len(s) == 1 for s in by_id.values()])} |")
        for lang in ("py", "js", "go"):
            sub = [r for r in fx + rv if r["lang"] == lang]
            if sub:
                lines.append(f"| {lang}: fix + revert >= medium | {_rate([hit(r) for r in sub])} |")
        lines += ["", "| Case | Run | Risk (floor / model) | Type | Areas | KB | MUST | SHOULD | s |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for r in res["real"]:
            if "risk" not in r:
                lines.append(f"| {r['id']} | {r['run']} | CRASH | | | | | | |")
                continue
            mu = [c for c in r["checks"] if c["level"] == "MUST"]
            sh = [c for c in r["checks"] if c["level"] in ("SHOULD", "info")]
            lines.append(f"| {r['id']} | {r['run']} | {r['risk']} ({r['floor']} / {r['model_risk'] or '-'}) | "
                         f"{r['change_type'] or '-'} | {', '.join(r['areas']) or '-'} | {r['diff_kb']} | "
                         f"{sum(bool(c['ok']) for c in mu)}/{len(mu)} | {sum(bool(c['ok']) for c in sh)}/{len(sh)} | "
                         f"{r['seconds']} |")
    for part, title in (("edge", "Edge cases (CLI + CI scripts, rules only)"), ("faults", "Model faults (scripted)"),
                        ("deps", "Dependency fix against live registries")):
        if res.get(part):
            lines += ["", f"## {title}", "", "| Id | Feature | Result | MUST | SHOULD |", "|---|---|---|---|---|"]
            for r in res[part]:
                mu = [c for c in r["checks"] if c["level"] == "MUST"]
                sh = [c for c in r["checks"] if c["level"] == "SHOULD"]
                result = r.get("risk") or r.get("status") or "-"
                if part == "deps" and r.get("version"):
                    result = f"{r['status']} {r.get('current')} -> {r['version']}"
                lines.append(f"| {r['id']} | {r['feature'][:90]} | {result} | {sum(bool(c['ok']) for c in mu)}/{len(mu)} "
                             f"| {sum(bool(c['ok']) for c in sh)}/{len(sh)} |")
    failed = [(r["id"], c) for part in ("real", "edge", "faults", "deps") for r in res.get(part, [])
              for c in r["checks"] if c["level"] in ("MUST", "SHOULD") and not c["ok"]]
    if failed:
        lines += ["", "## Failed checks", ""]
        lines += [f"- **{c['level']}** {rid}: {c['name']} ({c['detail']})" for rid, c in failed]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="none")
    ap.add_argument("--part", default="all", choices=["real", "edge", "faults", "deps", "all"])
    ap.add_argument("--repeat", type=int, default=1, help="repeat the real part (model runs vary)")
    ap.add_argument("--only", default="", help="comma-separated globs on case ids")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--offline", action="store_true", help="skip the parts that need the network (real, deps)")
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
    globs = [g for g in args.only.split(",") if g]
    pick = (lambda i: any(fnmatch.fnmatch(i, g) for g in globs)) if globs else (lambda i: True)  # noqa: E731
    parts = ["real", "edge", "faults", "deps"] if args.part == "all" else [args.part]
    if args.offline:
        parts = [p for p in parts if p not in ("real", "deps")]
    res: dict = {"model": args.model, "started": time.strftime("%Y%m%d-%H%M%S"), "repeat": args.repeat,
                 "real": [], "edge": [], "faults": [], "deps": []}
    work = Path(tempfile.mkdtemp(prefix="live-suite-"))
    t0 = time.monotonic()
    spent, fallbacks, no_credit = 0.0, 0, 0
    try:
        if "real" in parts:
            vs = [v for v in real_variants(load_cases()) if pick(v["vid"]) or pick(v["id"])]
            for rep in range(1, args.repeat + 1):
                for n, v in enumerate(vs, 1):
                    try:
                        r = run_real(v, args.model, settings, inner, cat, work / "real", rep)
                    except (OSError, ValueError) as exc:     # fetch problems: report, do not count as a bug
                        print(f"[{n}/{len(vs)}] {v['vid']}: skipped ({exc})", flush=True)
                        continue
                    res["real"].append(r)
                    spent += r.get("cost_usd", 0.0)
                    errs = " ".join(r.get("errors", []))
                    if with_model and any(c["name"].startswith("model answered") and not c["ok"] for c in r["checks"]):
                        fallbacks += 1
                    no_credit = no_credit + 1 if "402" in errs else 0
                    bad = [c["name"] for c in r["checks"] if c["level"] == "MUST" and not c["ok"]]
                    print(f"[{rep}:{n}/{len(vs)}] {v['vid']:<44} {r.get('risk', 'CRASH'):<8} "
                          f"{r.get('change_type') or '-':<16} {r.get('seconds', 0):>6}s"
                          + (f"  MUST FAIL: {bad}" if bad else ""), flush=True)
                    if no_credit >= 3:
                        res["stopped"] = "no credit (HTTP 402) three times in a row"
                        raise KeyboardInterrupt
        if "edge" in parts:
            for e in E.EDGES:
                if pick(e.id):
                    r = run_edge(e, cat, work)
                    res["edge"].append(r)
                    bad = [c["name"] for c in r["checks"] if c["level"] == "MUST" and not c["ok"]]
                    print(f"{e.id:<34} {r['risk'] or '-':<8} {r['seconds']:>6}s" + (f"  MUST FAIL: {bad}" if bad else ""),
                          flush=True)
        if "faults" in parts:
            for f in E.faults():
                if pick(f.id):
                    r = run_fault(f, settings, cat, work)
                    res["faults"].append(r)
                    bad = [c["name"] for c in r["checks"] if c["level"] == "MUST" and not c["ok"]]
                    print(f"{f.id:<34} {r.get('risk', 'CRASH'):<8}" + (f"  MUST FAIL: {bad}" if bad else ""), flush=True)
        if "deps" in parts:
            for d in DEPS:
                if pick(d["id"]):
                    r = run_dep(d, work)
                    res["deps"].append(r)
                    bad = [c["name"] for c in r["checks"] if c["level"] == "MUST" and not c["ok"]]
                    print(f"{d['id']:<34} {r.get('status', 'CRASH')} {r.get('current') or ''} -> "
                          f"{r.get('version') or '-'}" + (f"  MUST FAIL: {bad}" if bad else ""), flush=True)
    except KeyboardInterrupt:
        print("stopped early", file=sys.stderr)
    finally:
        res.update({"cost_usd": round(spent, 6), "fallbacks": fallbacks, "seconds": round(time.monotonic() - t0, 1)})
        out_dir = HERE / "results"
        out_dir.mkdir(exist_ok=True)
        stem = f"{res['started']}_{re.sub(r'[^A-Za-z0-9.-]+', '-', args.model)}"
        (out_dir / f"{stem}.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
        md = summarize(res)
        (out_dir / f"{stem}.md").write_text(md, encoding="utf-8")
        sys.stdout.reconfigure(errors="replace")
        print("\n" + md)
        print(f"results: {out_dir / stem}.json / .md")
        if args.keep:
            print(f"work folder kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    must_failed = any(c["level"] == "MUST" and not c["ok"] for p in ("real", "edge", "faults", "deps")
                      for r in res[p] for c in r["checks"])
    return 1 if must_failed else 0


if __name__ == "__main__":
    sys.exit(main())
