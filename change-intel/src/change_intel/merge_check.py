"""Merge logic-bug check: two branches that each pass alone but break each other once merged.

Git reports textual conflicts only. This module finds the cases where the merge is clean but the result is
wrong, by comparing what each branch changed against what the other branch added:

  removed_symbol_used    A removes or renames a function/class/export, B's new code uses it
  signature_mismatch     A changes a function signature, B's new code calls it the old way (Python)
  control_gap            A rolls a control (e.g. a decorator) out over existing routes, B adds a route without it
  duplicate_definition   both add a function with the same name to a file: the later one silently wins
  syntax_error           the merged file no longer parses (each branch parsed alone)
  emergent_risk          the merged change is riskier, or touches a new security area, than either branch alone
  tests_fail_after_merge the test command passes on both branches and fails on the merge result

Hard rule (same as the guard): this only adds findings and raises risk. It never lowers a risk or removes a
test. Everything it reads is untrusted data; nothing from the repo is executed except the optional,
caller-supplied test command, which runs in a throw-away worktree of the merge result.

Analysis is deterministic. Python gets the deep checks (ast); JavaScript/TypeScript gets the removed-export
check. Other languages get the merge-result assessment and the test run only.
"""

from __future__ import annotations

import ast
import re
import shlex
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .change import Change, FilePatch
from .config import RISKS, Settings, load_settings, max_risk, risk_rank

SECURITY_WORDS = re.compile(
    r"auth|login|logout|permission|perm_|session|token|csrf|acl|role|admin|crypto|verify|sanitiz|escape|"
    r"password|secret|owner|policy|guard|csp|cors", re.I)
ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "api_route", "websocket",
                 "api_view", "action"}
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_GIT_ENV = {"GIT_AUTHOR_NAME": "change-intel", "GIT_AUTHOR_EMAIL": "change-intel@localhost",
            "GIT_COMMITTER_NAME": "change-intel", "GIT_COMMITTER_EMAIL": "change-intel@localhost"}


class MergeCheckError(Exception):
    pass


# =========================================================================== git helpers

def _git(repo: Path, *args: str, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    import os
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace",
                       env={**os.environ, **(env or {})})
    if check and r.returncode != 0:
        raise MergeCheckError(f"git {' '.join(args[:3])} failed: {r.stderr.strip()[:300]}")
    return r


def _show(repo: Path, rev: str, path: str) -> str | None:
    r = _git(repo, "show", f"{rev}:{path}", check=False)
    return r.stdout if r.returncode == 0 else None


def _has_def(repo: Path, rev: str, name: str) -> bool:
    pat = rf"^\s*(async\s+)?(def|class)\s+{re.escape(name)}\b|^\s*{re.escape(name)}\s*="
    r = _git(repo, "grep", "-n", "-I", "-E", pat, rev, "--", "*.py", check=False)
    return bool(r.stdout.strip())


@dataclass
class Side:
    name: str          # "A" or "B"
    ref: str
    sha: str
    change: Change     # base...side

    def paths(self, suffixes: tuple[str, ...]) -> list[FilePatch]:
        return [f for f in self.change.files if f.path.endswith(suffixes) or (f.old_path or "").endswith(suffixes)]


# =========================================================================== python analysis

def _sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, drop_first: bool) -> dict:
    a = fn.args
    pos = [x.arg for x in (*a.posonlyargs, *a.args)]
    defaults = len(a.defaults)
    if drop_first and pos:
        pos = pos[1:]
    required = max(0, len(pos) - defaults)
    kwonly = [x.arg for x in a.kwonlyargs]
    kw_required = [x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
    return {"pos": pos, "required": required, "kwonly": kwonly, "kw_required": kw_required,
            "vararg": a.vararg is not None, "kwarg": a.kwarg is not None}


def _deco_name(d: ast.expr) -> str:
    if isinstance(d, ast.Call):
        d = d.func
    parts = []
    while isinstance(d, ast.Attribute):
        parts.append(d.attr)
        d = d.value
    if isinstance(d, ast.Name):
        parts.append(d.id)
    return ".".join(reversed(parts))


def _is_route(decos: list[ast.expr]) -> bool:
    return any(_deco_name(d).rsplit(".", 1)[-1] in ROUTE_METHODS and "." in _deco_name(d) for d in decos)


def py_defs(src: str) -> dict[str, dict] | None:
    """qualname -> {sig, decos, route, line}. None when the file does not parse."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return None
    out: dict[str, dict] = {}

    def visit(body, prefix: str, in_class: bool) -> None:
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decos = [_deco_name(d) for d in n.decorator_list]
                is_static = "staticmethod" in decos
                out[prefix + n.name] = {
                    "sig": _sig(n, drop_first=in_class and not is_static), "decos": decos,
                    "route": _is_route(n.decorator_list), "line": n.lineno}
            elif isinstance(n, ast.ClassDef):
                out[prefix + n.name] = {"sig": None, "decos": [], "route": False, "line": n.lineno}
                visit(n.body, prefix + n.name + ".", True)

    visit(tree.body, "", False)
    return out


def _bare(q: str) -> str:
    return q.rsplit(".", 1)[-1]


def _call_fits(sig: dict, call: ast.Call) -> bool | None:
    """True/False when decidable, None when the call uses *args / **kwargs we cannot see through."""
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return None
    n = len(call.args)
    kws = [k.arg for k in call.keywords]
    if n > len(sig["pos"]) and not sig["vararg"]:
        return False
    for k in kws:
        if k not in sig["pos"][n:] and k not in sig["kwonly"] and not sig["kwarg"]:
            return False
    if n < sig["required"]:
        missing = sig["pos"][n:sig["required"]]
        if any(m not in kws for m in missing):
            return False
    if any(k not in kws for k in sig["kw_required"]):
        return False
    return True


def _uses(src: str, names: set[str], lines: set[int]):
    """Yield (name, node, kind) for references to `names` on `lines` (kind: 'call' | 'ref')."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        ln = getattr(node, "lineno", None)
        if ln is None:
            continue
        end = getattr(node, "end_lineno", ln) or ln
        hit = any(x in lines for x in range(ln, min(end, ln + 3) + 1))
        if not hit:
            continue
        if isinstance(node, ast.Call):
            f = node.func
            nm = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            if nm in names and ln in lines:
                yield nm, node, "call"
        elif isinstance(node, ast.Name) and node.id in names and node.lineno in lines:
            yield node.id, node, "ref"
        elif isinstance(node, ast.Attribute) and node.attr in names and node.lineno in lines:
            yield node.attr, node, "ref"
        elif isinstance(node, ast.ImportFrom) and node.lineno in lines:
            for al in node.names:
                if al.name in names:
                    yield al.name, node, "ref"


def _line(src: str, no: int) -> str:
    ls = src.splitlines()
    return ls[no - 1].strip()[:160] if 0 < no <= len(ls) else ""


def _finding(kind: str, severity: str, title: str, why: str, a: Side, b: Side, evidence: list[dict],
             category: str | None = None) -> dict:
    f = {"kind": kind, "severity": severity, "title": title, "why": why, "evidence": evidence}
    if category:
        f["category"] = category
    return f


# --------------------------------------------------------------------------- the two-way checks

def _symbol_changes(repo: Path, base: str, x: Side) -> tuple[dict[str, dict], set[str]]:
    """What side X did to Python functions: (changed signatures {bare: {old,new,file}}, removed bare names)."""
    changed: dict[str, dict] = {}
    removed: set[str] = set()
    for f in x.paths((".py",)):
        old_src = _show(repo, base, f.old_path) if f.old_path else None
        new_src = _show(repo, x.sha, f.new_path) if f.new_path else None
        old = py_defs(old_src) if old_src is not None else {}
        new = py_defs(new_src) if new_src is not None else {}
        if old is None:
            continue
        if new is None:
            continue  # reported by the syntax check
        for q, d in old.items():
            if q not in new:
                nm = _bare(q)
                if not any(_bare(k) == nm for k in new) and not _has_def(repo, x.sha, nm):
                    removed.add(nm)
            elif d["sig"] is not None and new[q]["sig"] is not None and d["sig"] != new[q]["sig"]:
                changed[_bare(q)] = {"old": d["sig"], "new": new[q]["sig"], "file": f.path, "qual": q}
    return changed, removed


def _crosscheck_python(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    """X changed or removed something; look at what Y newly wrote that depends on it."""
    changed, removed = _symbol_changes(repo, base, x)
    if not changed and not removed:
        return []
    names = set(changed) | removed
    out: list[dict] = []
    seen: set[tuple] = set()
    for f in y.paths((".py",)):
        if not f.new_path:
            continue
        src = _show(repo, y.sha, f.new_path)
        if src is None:
            continue
        for nm, node, kind in _uses(src, names, f.added_lines):
            key = (nm, f.path, node.lineno)
            if key in seen:
                continue
            ev = [{"branch": y.name, "file": f.path, "line": node.lineno, "text": _line(src, node.lineno)}]
            sec = bool(SECURITY_WORDS.search(nm))
            if nm in removed:
                seen.add(key)
                out.append(_finding(
                    "removed_symbol_used", "critical" if sec else "high",
                    f"`{nm}` is removed on {x.name} but used by new code on {y.name}",
                    f"Branch {x.name} deletes or renames `{nm}`; branch {y.name} adds code that still uses it. "
                    f"Each branch is fine alone; the merge fails at runtime (NameError/ImportError) or, for a "
                    f"security helper, loses the check.", x, y, ev, "authorization" if sec else None))
            elif kind == "call":
                ch = changed[nm]
                if _call_fits(ch["new"], node) is False:
                    seen.add(key)
                    ev.append({"branch": x.name, "file": ch["file"], "text": f"signature of `{ch['qual']}` changed"})
                    out.append(_finding(
                        "signature_mismatch", "critical" if sec else "high",
                        f"`{nm}()` signature changed on {x.name}; call added on {y.name} uses the old one",
                        f"Branch {x.name} changed the parameters of `{nm}`; the call branch {y.name} adds does not "
                        f"match the new signature (TypeError at runtime).", x, y, ev,
                        "authorization" if sec else None))
    return out


def _routes(src: str | None) -> dict[str, dict] | None:
    if src is None:
        return {}
    d = py_defs(src)
    if d is None:
        return None
    return {q: v for q, v in d.items() if v["route"]}


def _control_rollout(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    """X puts control D on >= 2 existing routes; Y adds a route next to them without D."""
    rollouts: dict[str, set[str]] = {}   # decorator -> directories it was rolled out in
    for f in x.paths((".py",)):
        if not (f.old_path and f.new_path):
            continue
        before, after = _routes(_show(repo, base, f.old_path)), _routes(_show(repo, x.sha, f.new_path))
        if not before or not after:
            continue
        gained: dict[str, int] = {}
        for q, v in after.items():
            if q in before:
                for d in set(v["decos"]) - set(before[q]["decos"]):
                    if _deco_name_is_control(d):
                        gained[d] = gained.get(d, 0) + 1
        for d, n in gained.items():
            if n >= 2:
                rollouts.setdefault(d, set()).add(str(Path(f.new_path).parent))
    if not rollouts:
        return []
    out: list[dict] = []
    for f in y.paths((".py",)):
        if not f.new_path:
            continue
        after = _routes(_show(repo, y.sha, f.new_path))
        before = _routes(_show(repo, base, f.old_path)) if f.old_path else {}
        if not after:
            continue
        for q, v in after.items():
            if q in (before or {}):
                continue
            for d, dirs in rollouts.items():
                if str(Path(f.new_path).parent) in dirs and d not in v["decos"]:
                    cat = "authorization" if SECURITY_WORDS.search(d) else "security_config"
                    out.append(_finding(
                        "control_gap", "high",
                        f"New route `{q}` on {y.name} lacks `@{d}`, which {x.name} added to the existing routes",
                        f"Branch {x.name} protects the existing routes in this area with `@{d}`; branch {y.name} adds "
                        f"`{q}` without it. After the merge the new route is the only unprotected one, and there is "
                        f"no git conflict.", x, y,
                        [{"branch": y.name, "file": f.path, "line": v["line"], "text": f"def {q}(...)"},
                         {"branch": x.name, "file": f.path, "text": f"@{d} added to the existing routes"}], cat))
    return out


def _deco_name_is_control(d: str) -> bool:
    last = d.rsplit(".", 1)[-1]
    return last not in ROUTE_METHODS and last not in {"staticmethod", "classmethod", "property", "wraps",
                                                      "cache", "lru_cache", "cached_property"}


# --------------------------------------------------------------------------- JS / TS

_JS_EXPORT = re.compile(r"export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|const|let|var|class)\s+([A-Za-z_$][\w$]*)")


def _js_exports(src: str | None) -> set[str]:
    return set(_JS_EXPORT.findall(src)) if src else set()


def _crosscheck_js(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    removed: dict[str, str] = {}
    for f in x.paths(JS_EXT):
        old = _js_exports(_show(repo, base, f.old_path) if f.old_path else None)
        new = _js_exports(_show(repo, x.sha, f.new_path) if f.new_path else None)
        for nm in old - new:
            removed[nm] = f.path
    out: list[dict] = []
    for f in y.paths(JS_EXT):
        added = [ln[1:] for ln in f.text.split("\n") if ln.startswith("+") and not ln.startswith("+++")]
        for nm, where in removed.items():
            for ln in added:
                if re.search(rf"(?<![\w$.]){re.escape(nm)}(?![\w$])", ln):
                    sec = bool(SECURITY_WORDS.search(nm))
                    out.append(_finding(
                        "removed_symbol_used", "critical" if sec else "high",
                        f"export `{nm}` is removed on {x.name} but used by new code on {y.name}",
                        f"Branch {x.name} removes the export in {where}; branch {y.name} adds code that uses it.",
                        x, y, [{"branch": y.name, "file": f.path, "text": ln.strip()[:160]}],
                        "authorization" if sec else None))
                    break
    return out


# --------------------------------------------------------------------------- merge-result checks

def _merged_python(repo: Path, base: str, a: Side, b: Side, merged: str) -> list[dict]:
    out: list[dict] = []
    paths = {f.new_path for s in (a, b) for f in s.paths((".py",)) if f.new_path}
    for p in sorted(paths):
        m = _show(repo, merged, p)
        if m is None:
            continue
        md = py_defs(m)
        sa, sb = _show(repo, a.sha, p), _show(repo, b.sha, p)
        if md is None:
            if all(py_defs(s) is not None for s in (sa, sb) if s is not None):
                out.append(_finding("syntax_error", "critical", f"`{p}` does not parse after the merge",
                                    "Each branch parses alone; the merged text is not valid Python.", a, b,
                                    [{"file": p, "text": "SyntaxError in merge result"}]))
            continue
        counts = []
        for s in (_show(repo, base, p), sa, sb, m):
            d = py_defs(s) if s is not None else {}
            c: dict[str, int] = {}
            if d is not None:
                try:
                    for n in ast.parse(s or "").body:
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            c[n.name] = c.get(n.name, 0) + 1
                except (SyntaxError, ValueError):
                    pass
            counts.append(c)
        cb, ca, cbb, cm = counts
        for nm, n in cm.items():
            if n >= 2 and max(cb.get(nm, 0), ca.get(nm, 0), cbb.get(nm, 0)) <= 1:
                sec = bool(SECURITY_WORDS.search(nm))
                out.append(_finding(
                    "duplicate_definition", "high" if sec else "medium",
                    f"`{nm}` is defined twice in `{p}` after the merge",
                    "Both branches added a definition with this name. Python keeps only the last one, so one "
                    "branch's behaviour silently disappears (no conflict, no error).", a, b,
                    [{"file": p, "text": f"def {nm} appears {n} times"}], "authorization" if sec else None))
    return out


def _run(cmd: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)[-1500:]
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except OSError as exc:
        return 127, str(exc)


def _tests_on(repo: Path, rev: str, cmd: list[str], timeout: int) -> tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix="ci-merge-") as tmp:
        wt = Path(tmp) / "wt"
        _git(repo, "worktree", "add", "--detach", str(wt), rev)
        try:
            return _run(cmd, wt, timeout)
        finally:
            _git(repo, "worktree", "remove", "--force", str(wt), check=False)


# =========================================================================== entry point

def check_merge(repo: str | Path, ref_a: str, ref_b: str, *, model: str = "none", settings: Settings | None = None,
                test_cmd: str | None = None, test_timeout: int = 900) -> dict:
    """Compare two branches that are about to be merged. Returns the report (see module docstring)."""
    from .engine import assess_change  # late import: engine imports a lot

    repo = Path(repo)
    s = settings or load_settings()
    sha_a = _git(repo, "rev-parse", "--verify", f"{ref_a}^{{commit}}").stdout.strip()
    sha_b = _git(repo, "rev-parse", "--verify", f"{ref_b}^{{commit}}").stdout.strip()
    base = _git(repo, "merge-base", sha_a, sha_b).stdout.strip()
    if not base:
        raise MergeCheckError("the branches share no history")
    a = Side("A", ref_a, sha_a, Change.from_git(repo, base, sha_a, f"A:{ref_a}"))
    b = Side("B", ref_b, sha_b, Change.from_git(repo, base, sha_b, f"B:{ref_b}"))
    report: dict = {"base": base, "a": {"ref": ref_a, "sha": sha_a}, "b": {"ref": ref_b, "sha": sha_b},
                    "files": {"a": [f.path for f in a.change.files], "b": [f.path for f in b.change.files]},
                    "clean_merge": None, "conflicts": [], "findings": [], "notes": []}

    findings: list[dict] = []
    for x, y in ((a, b), (b, a)):
        findings += _crosscheck_python(repo, base, x, y)
        findings += _control_rollout(repo, base, x, y)
        findings += _crosscheck_js(repo, base, x, y)

    mt = _git(repo, "merge-tree", "--write-tree", "--name-only", "--no-messages", sha_a, sha_b, check=False)
    merged = None
    if mt.returncode == 0:
        report["clean_merge"] = True
        tree = mt.stdout.split("\n", 1)[0].strip()
        merged = _git(repo, "commit-tree", tree, "-p", sha_a, "-p", sha_b, "-m", "change-intel merge preview",
                      env=_GIT_ENV).stdout.strip()
        report["merged_sha"] = merged
    elif mt.returncode == 1:
        report["clean_merge"] = False
        report["conflicts"] = [ln for ln in mt.stdout.split("\n")[1:] if ln.strip()]
        report["notes"].append("textual conflicts: git already blocks this merge; the checks below ran on the "
                               "two branches only")
    else:
        report["notes"].append(f"git merge-tree failed: {mt.stderr.strip()[:200]}")

    if merged:
        findings += _merged_python(repo, base, a, b, merged)
        # risk of the combination vs each branch alone (rules always; the model too when asked)
        risks = {}
        cats: dict[str, set] = {}
        for name, rev in (("a", sha_a), ("b", sha_b), ("merged", merged)):
            asm, _ = assess_change(Change.from_git(repo, base, rev, f"{name}"), model, s)
            risks[name] = asm["risk_level"]
            cats[name] = {c["name"] for c in asm.get("categories", [])}
        report["risk"] = {**risks}
        alone = max(risks["a"], risks["b"], key=risk_rank)
        new_cats = cats["merged"] - cats["a"] - cats["b"]
        if risk_rank(risks["merged"]) > risk_rank(alone) or new_cats:
            findings.append(_finding(
                "emergent_risk", "high" if risk_rank(risks["merged"]) >= risk_rank("high") else "medium",
                "The combined change is riskier than either branch alone",
                f"Risk: A {risks['a']}, B {risks['b']}, merged {risks['merged']}"
                + (f"; new security areas only in the merge: {', '.join(sorted(new_cats))}" if new_cats else ""),
                a, b, [{"file": "(merge result)", "text": f"risk {risks['merged']}"}]))
        if test_cmd:
            cmd = shlex.split(test_cmd)
            rc_m, out_m = _tests_on(repo, merged, cmd, test_timeout)
            report["tests"] = {"command": test_cmd, "merged": rc_m}
            if rc_m != 0:
                rc_a, _ = _tests_on(repo, sha_a, cmd, test_timeout)
                rc_b, _ = _tests_on(repo, sha_b, cmd, test_timeout)
                report["tests"].update({"a": rc_a, "b": rc_b})
                alone_ok = rc_a == 0 and rc_b == 0
                findings.append(_finding(
                    "tests_fail_after_merge", "high" if alone_ok else "medium",
                    "Tests fail on the merge result" + (" but pass on both branches" if alone_ok else ""),
                    "Each branch passes its own tests; the combination does not. Output tail:\n" + out_m
                    if alone_ok else "Tests also fail on at least one branch alone, so this is not only a merge "
                    "problem. Output tail:\n" + out_m, a, b, [{"file": "(tests)", "text": test_cmd}]))

    # same finding can come from both directions or two lines: keep one per (kind, title)
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq.setdefault((f["kind"], f["title"]), f)
    findings = sorted(uniq.values(), key=lambda f: -risk_rank(f["severity"]))
    report["findings"] = findings
    top = "none"
    for f in findings:
        top = max_risk(top, f["severity"])
    report["risk_level"] = top
    report["human_review"] = bool(findings) and risk_rank(top) >= risk_rank("medium") or report["clean_merge"] is False
    # tests to add on the merge result; never fewer than the baseline (the caller runs this on top of it)
    report["required_tests"] = ["full_test_suite_on_merge_result"] if findings else []
    report["verdict"] = ("block" if risk_rank(top) >= risk_rank("high")
                         else "review" if findings else "ok")
    return report


def render_text(r: dict) -> str:
    out = [f"merge check {r['a']['ref']} + {r['b']['ref']} (base {r['base'][:10]})",
           f"  clean git merge: {r['clean_merge']}   verdict: {r['verdict']}   risk: {r['risk_level']}"]
    if r.get("risk"):
        out.append("  assessed risk alone/merged: A {a}, B {b}, merged {merged}".format(**r["risk"]))
    for n in r["notes"]:
        out.append(f"  note: {n}")
    if not r["findings"]:
        out.append("  no cross-branch problems found")
    for f in r["findings"]:
        out.append(f"  [{f['severity']}] {f['kind']}: {f['title']}")
        out.append(f"      {f['why'].splitlines()[0]}")
        for e in f["evidence"][:3]:
            loc = e.get("file", "") + (f":{e['line']}" if e.get("line") else "")
            out.append(f"      - {e.get('branch', '')} {loc}  {e.get('text', '')}".rstrip())
    return "\n".join(out)


def render_markdown(r: dict) -> str:
    icon = {"ok": "OK", "review": "REVIEW", "block": "BLOCK"}[r["verdict"]]
    lines = [f"## Merge check: {icon}", "",
             f"`{r['a']['ref']}` + `{r['b']['ref']}` (base `{r['base'][:10]}`). Clean git merge: "
             f"**{r['clean_merge']}**. Risk: **{r['risk_level']}**.", ""]
    if not r["findings"]:
        lines.append("No cross-branch problems found.")
    for f in r["findings"]:
        lines += [f"### [{f['severity']}] {f['title']}", "", f["why"], ""]
        for e in f["evidence"]:
            loc = e.get("file", "") + (f":{e['line']}" if e.get("line") else "")
            lines.append(f"- {e.get('branch', '')} `{loc}` {e.get('text', '')}".rstrip())
        lines.append("")
    if r["required_tests"]:
        lines.append("Run on the merge result (on top of the baseline): " + ", ".join(r["required_tests"]))
    return "\n".join(lines) + "\n"
