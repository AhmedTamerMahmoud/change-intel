"""Merge logic-bug check: two branches that each pass alone but break each other once merged.

Git reports textual conflicts only. This module finds the cases where the merge is clean but the result is
wrong, by comparing what each branch changed against what the other branch newly wrote:

  removed_symbol_used    A removes or renames a function/class/export, B's new code uses it
  signature_mismatch     A changes a function or constructor signature, B's new call does not fit it (Python)
  control_gap            A rolls a control (a decorator) out over existing routes, B adds a route there without it
  duplicate_definition   both add a top-level function/class with the same name to one file: the later one wins
  syntax_error           the merged file no longer parses although each branch parses alone
  emergent_risk          the engine rates the merged change higher, or in a new security area, than either branch
  tests_fail_after_merge the test command fails on the merge result (re-run on each branch to show they pass alone)

With `present_state` (the pull request against the base branch as it is now: ci/run_merge.py, plan step 21.1), two more
checks look at the head alone, because once the base has been merged into the branch nothing is "between" them:

  stale_reference        a new line uses a name the head no longer defines (Python: not bound anywhere in the file,
                         not a builtin; JS / TS: a relative named import the target module no longer exports)
  control_gap            a new write route lacks a control that every existing write route sharing its other
                         controls has (or that every existing write route has), in the same file (Python)

Hard rule (same as the guard): this only adds findings and raises risk. It never lowers a risk or removes a
test. Everything read from the repo is untrusted data; nothing from the repo is executed except the optional,
caller-supplied test command, which runs in a throw-away worktree.

Deterministic. Python gets the deep checks (ast); JavaScript/TypeScript gets the removed-export check; every
language gets the merge-result assessment and the test run. Matching is by name (no type information): when the
name is defined more than once in the repo the finding is kept but downgraded to medium and says so.
"""

from __future__ import annotations

import ast
import builtins
import re
import symtable
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import merge_django, merge_js
from .change import Change, FilePatch
from .config import Settings, load_settings, max_risk, risk_rank
from .proc import BOT_IDENTITY, git, run_cmd, split_cmd

SECURITY_WORDS = re.compile(
    r"auth|login|logout|permission|perm_|session|token|csrf|acl|role|admin|crypto|verify|sanitiz|escape|"
    r"password|secret|owner|policy|guard|csp|cors", re.I)
ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "api_route", "websocket"}
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
NOT_CONTROLS = {"staticmethod", "classmethod", "property", "wraps", "cache", "lru_cache", "cached_property",
                "abstractmethod", "override", "overload"}
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")


class MergeCheckError(Exception):
    pass


def _git(repo: Path, *args: str, check: bool = True, env: dict | None = None):
    return git(repo, *args, check=check, env=env, error=MergeCheckError)


def _show(repo: Path, rev: str, path: str | None) -> str | None:
    if not path:
        return None
    r = _git(repo, "show", f"{rev}:{path}", check=False)
    return r.stdout if r.returncode == 0 else None


def _grep_count(repo: Path, rev: str, pattern: str, globs: tuple[str, ...]) -> int:
    r = _git(repo, "grep", "-c", "-I", "-E", pattern, rev, "--", *globs, check=False)
    return sum(int(ln.rsplit(":", 1)[1]) for ln in r.stdout.splitlines() if ln.rsplit(":", 1)[-1].isdigit())


def _py_def_count(repo: Path, rev: str, name: str) -> int:
    return _grep_count(repo, rev, rf"^\s*(async\s+)?(def|class)\s+{re.escape(name)}\b|^{re.escape(name)}\s*=",
                       ("*.py",))


@dataclass
class Side:
    name: str          # "A" or "B"
    ref: str
    sha: str
    change: Change     # merge-base...side

    def paths(self, suffixes: tuple[str, ...]) -> list[FilePatch]:
        return [f for f in self.change.files if f.path.endswith(suffixes) or (f.old_path or "").endswith(suffixes)]


def _finding(kind: str, severity: str, title: str, why: str, evidence: list[dict], category: str | None = None) -> dict:
    f = {"kind": kind, "severity": severity, "title": title, "why": why, "evidence": evidence}
    if category:
        f["category"] = category
    return f


def _line(src: str, no: int) -> str:
    ls = src.splitlines()
    return ls[no - 1].strip()[:160] if 0 < no <= len(ls) else ""


# =========================================================================== python: definitions

def _sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, drop_first: bool) -> dict:
    a = fn.args
    pos = [x.arg for x in (*a.posonlyargs, *a.args)]
    n_defaults = len(a.defaults)
    if drop_first and pos:
        pos = pos[1:]
    return {"pos": pos, "required": max(0, len(pos) - n_defaults),
            "kwonly": [x.arg for x in a.kwonlyargs],
            "kw_required": [x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if d is None],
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


def _is_route(decos: list[str]) -> bool:
    """`@app.route(...)`, `@router.get(...)`, `@bp.post(...)`: a route decorator on some app/router object."""
    return any("." in d and d.rsplit(".", 1)[-1] in ROUTE_METHODS for d in decos)


def _route_methods(decos: list[ast.expr]) -> frozenset[str] | None:
    """HTTP methods a route answers: from `@app.post(...)`, or `@app.route(..., methods=[...])` with a literal list.
    None when unknown (no explicit list, a computed one, or not a route), which callers treat as "any method"."""
    found: set[str] = set()
    for d in decos:
        name = _deco_name(d)
        last = name.rsplit(".", 1)[-1]
        if "." not in name or last not in ROUTE_METHODS:
            continue
        if last in HTTP_METHODS:
            found.add(last.upper())
            continue
        kw = next((k for k in d.keywords if k.arg == "methods"), None) if isinstance(d, ast.Call) else None
        if kw is None or not isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)) or not kw.value.elts or not all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in kw.value.elts):
            return None
        found |= {e.value.upper() for e in kw.value.elts}
    return frozenset(found) or None


def py_defs(src: str | None) -> dict[str, dict] | None:
    """qualname -> {kind: function|method|class, sig, decos, route, methods, line}. {} for no file, None when it
    does not parse. A class's sig is its constructor's (without self), or None when it has no __init__ of its own.
    methods: the HTTP methods of a route when its decorators name them, else None."""
    if src is None:
        return {}
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return None
    out: dict[str, dict] = {}

    def visit(body, prefix: str, in_class: bool) -> None:
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decos = [_deco_name(d) for d in n.decorator_list]
                out[prefix + n.name] = {
                    "kind": "method" if in_class else "function",
                    "sig": _sig(n, drop_first=in_class and "staticmethod" not in decos),
                    "decos": decos, "route": _is_route(decos), "methods": _route_methods(n.decorator_list),
                    "line": n.lineno}
            elif isinstance(n, ast.ClassDef):
                init = next((x for x in n.body if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))
                             and x.name == "__init__"), None)
                out[prefix + n.name] = {"kind": "class", "sig": _sig(init, True) if init else None,
                                        "decos": [], "route": False, "methods": None, "line": n.lineno}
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
    if any(m not in kws for m in sig["pos"][n:sig["required"]]):
        return False
    return all(k in kws for k in sig["kw_required"])


# =========================================================================== python: cross-branch checks

def _symbol_changes(repo: Path, base: str, x: Side) -> tuple[dict[str, dict], dict[str, dict]]:
    """What side X did to Python definitions: ({bare: changed-signature info}, {bare: removal info})."""
    changed: dict[str, dict] = {}
    removed: dict[str, dict] = {}
    for f in x.paths((".py",)):
        old = py_defs(_show(repo, base, f.old_path))
        new = py_defs(_show(repo, x.sha, f.new_path))
        if old is None or new is None:
            continue  # an unparsable side is the syntax check's business
        new_bare = {_bare(k) for k in new}
        module = PurePosixPath(f.old_path or f.path).stem
        for q, d in old.items():
            nm = _bare(q)
            if nm.startswith("__") and nm.endswith("__"):
                continue  # dunders are reached through the class (constructor sig) or the language
            if q not in new:
                if nm not in new_bare and _py_def_count(repo, x.sha, nm) == 0:
                    removed[nm] = {"file": f.path, "kind": d["kind"], "module": module}
            elif d["sig"] != new[q]["sig"] and new[q]["sig"] is not None and d["sig"] is not None:
                changed[nm] = {"old": d["sig"], "new": new[q]["sig"], "file": f.path, "qual": q, "kind": d["kind"]}
    return changed, removed


def _calls_and_refs(src: str, lines: set[int]):
    """Nodes that start on one of `lines`: calls (name, node, is_attribute) and references (name, node, base)."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return [], []
    calls, refs = [], []
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) not in lines:
            continue
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                calls.append((f.id, node, False))
            elif isinstance(f, ast.Attribute):
                calls.append((f.attr, node, True))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):   # not `x = ...`
            refs.append((node.id, node, None))
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            refs.append((node.attr, node, node.value.id if isinstance(node.value, ast.Name) else ""))
        elif isinstance(node, ast.ImportFrom):
            for al in node.names:
                refs.append((al.name, node, (node.module or "").rsplit(".", 1)[-1]))
    return calls, refs


def _crosscheck_python(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    """X changed or removed a definition; look at what Y newly wrote that depends on it."""
    changed, removed = _symbol_changes(repo, base, x)
    if not changed and not removed:
        return []
    out: list[dict] = []
    for f in y.paths((".py",)):
        src = _show(repo, y.sha, f.new_path)
        if src is None:
            continue
        calls, refs = _calls_and_refs(src, f.added_lines)
        for nm, node, base_name in refs:
            r = removed.get(nm)
            if r is None:
                continue
            # a bare name, `from module import name`, `module.name`, or `obj.name` for a removed method;
            # not `other_obj.name` for a removed top-level function (some unrelated attribute)
            if not (base_name is None or base_name == r["module"] or r["kind"] == "method"):
                continue
            sec = bool(SECURITY_WORDS.search(nm))
            out.append(_finding(
                "removed_symbol_used", "critical" if sec else "high",
                f"`{nm}` is removed on {x.name} but used by new code on {y.name}",
                f"Branch {x.name} deletes or renames `{nm}` ({r['file']}); branch {y.name} adds code that still uses "
                f"it. Each branch is fine alone; after the merge this fails at runtime (NameError / ImportError / "
                f"AttributeError){', and a security check is lost' if sec else ''}.",
                [{"branch": y.name, "file": f.path, "line": node.lineno, "text": _line(src, node.lineno)},
                 {"branch": x.name, "file": r["file"], "text": f"`{nm}` removed"}],
                "authorization" if sec else None))
        for nm, node, is_attr in calls:
            ch = changed.get(nm)
            if ch is None or (ch["kind"] == "method" and not is_attr):
                continue
            if _call_fits(ch["new"], node) is not False or _call_fits(ch["old"], node) is False:
                continue  # fits the new signature, or was already wrong before X (not a merge problem)
            ambiguous = _py_def_count(repo, y.sha, nm) > 1
            sec = bool(SECURITY_WORDS.search(nm))
            sev = "medium" if ambiguous else "critical" if sec else "high"
            out.append(_finding(
                "signature_mismatch", sev,
                f"`{nm}()` signature changed on {x.name}; a call added on {y.name} uses the old one",
                f"Branch {x.name} changed the parameters of `{ch['qual']}` ({ch['file']}); the call branch {y.name} "
                f"adds matches the old signature, not the new one (TypeError at runtime)."
                + (f" `{nm}` is defined more than once in the repo, so this call may be to another one." if ambiguous else ""),
                [{"branch": y.name, "file": f.path, "line": node.lineno, "text": _line(src, node.lineno)},
                 {"branch": x.name, "file": ch["file"], "text": f"`{ch['qual']}` signature changed"}],
                "authorization" if sec else None))
    return out


def _routes(src: str | None) -> dict[str, dict] | None:
    d = py_defs(src)
    return None if d is None else {q: v for q, v in d.items() if v["route"]}


class _Django:
    """The Django routes of a repository at one revision (plan step 26.4); url files are read once per revision."""

    def __init__(self, repo: Path):
        self.repo = repo
        self._urls: dict[str, dict[str, dict[str, list[str]]]] = {}

    def urls(self, rev: str) -> dict[str, dict[str, list[str]]]:
        if rev not in self._urls:
            r = _git(self.repo, "grep", "-l", "-z", "-I", "-E", r"django|rest_framework", rev, "--", "*urls*.py", "*urls/*.py",
                     "*router*.py", check=False)
            paths = [p.split(":", 1)[-1] for p in r.stdout.split("\0") if p]
            self._urls[rev] = {p: merge_django.url_views(_show(self.repo, rev, p)) for p in paths if merge_django.is_urls(p)}
        return self._urls[rev]

    def routes(self, rev: str, path: str | None) -> dict[str, dict]:
        urls = self.urls(rev) if path else {}
        table = merge_django.nearest(path, urls) if urls else {}
        return merge_django.routes(_show(self.repo, rev, path), table) if table else {}

    def files(self, base: str, side: Side) -> list[tuple[str | None, str]]:
        """(old path, new path) of the files that can hold a route this side changed: its Python files, and for a changed
        urls.py the views next to it (wrapping a view in urls.py changes no view file)."""
        out = {f.new_path: f.old_path for f in side.paths((".py",)) if f.new_path}
        if not self.urls(side.sha):
            return []
        for u in [p for p in out if merge_django.is_urls(p)]:
            here = str(PurePosixPath(u).parent)
            ls = _git(self.repo, "ls-tree", "-r", "-z", "--name-only", side.sha, "--", *([] if here == "." else [here]), check=False)
            names = "|".join(re.escape(n) for n in self.urls(side.sha).get(u, {}))
            if not names:
                continue
            hit = _git(self.repo, "grep", "-l", "-z", "-E", rf"^(async )?(def|class) ({names})\b", side.sha, "--", *(
                [here] if here != "." else ["*.py"]), check=False)
            known = set(ls.stdout.split("\0"))
            for p in [x.split(":", 1)[-1] for x in hit.stdout.split("\0") if x][:40]:
                if p in known and p not in out:
                    out[p] = p
        return [(old, new) for new, old in out.items()]


def _control_rollout_django(repo: Path, base: str, x: Side, y: Side, dj: _Django) -> list[dict]:
    """The Django form of _control_rollout: X puts control D on >= 2 existing views, Y routes a view of the same app
    without D (or anything that includes D)."""
    gained: dict[tuple[str, str], dict] = {}          # (control, folder) -> views, methods, files
    for old, new in dj.files(base, x):
        before, after = dj.routes(base, old), dj.routes(x.sha, new)
        for q, v in after.items():
            if q in before and not before[q]["opaque"]:
                for d in set(v["decos"]) - set(before[q]["decos"]):
                    g = gained.setdefault((d, str(PurePosixPath(new).parent)), {"n": 0, "methods": frozenset(), "files": set()})
                    g["n"] += 1
                    g["methods"] = _any_method(g["methods"], v["methods"])
                    g["files"].add(new)
    gained = {k: g for k, g in gained.items() if g["n"] >= 2}
    if not gained:
        return []
    out: list[dict] = []
    for old, new in dj.files(base, y):
        before, after = dj.routes(base, old), dj.routes(y.sha, new)
        for q, v in after.items():
            if q in before:
                continue
            for (d, folder), g in gained.items():
                if folder != str(PurePosixPath(new).parent) or merge_django.has(v, d) or _method_exempt(g["methods"], v["methods"]):
                    continue
                out.append(_finding(
                    "control_gap", "high",
                    f"New view `{q}` on {y.name} lacks `{d}`, which {x.name} added to the existing views",
                    f"Branch {x.name} protects {g['n']} existing views here with `{d}` (a decorator, a mixin, permission_classes or a "
                    f"wrapper in urls.py); branch {y.name} adds the path to `{q}` without it. After the merge the new view is "
                    f"the only one without the control, and git reports no conflict.",
                    [{"branch": y.name, "file": new, "line": v["line"], "text": q},
                     {"branch": x.name, "file": ", ".join(sorted(g["files"])[:3]), "text": f"{d} added to the existing views"}],
                    "authorization" if SECURITY_WORDS.search(d) else "security_config"))
    return out


def _is_control(d: str) -> bool:
    last = d.rsplit(".", 1)[-1]
    return bool(d) and last not in ROUTE_METHODS and last not in NOT_CONTROLS


def _any_method(a: frozenset[str] | None, b: frozenset[str] | None) -> frozenset[str] | None:
    return None if a is None or b is None else a | b


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _method_exempt(rolled: frozenset[str] | None, new: frozenset[str] | None) -> bool:
    """A control rolled out over write routes only (a CSRF check on POST / PUT / DELETE) does not belong on a new
    read-only route. Anything else does: a login check added to GET routes is needed even more on a new DELETE
    route (plan step 3.1: the earlier rule, "no shared method", hid that case). Unknown methods = any."""
    return rolled is not None and new is not None and not rolled & SAFE_METHODS and new <= SAFE_METHODS


def _control_rollout(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    """X puts control D on >= 2 existing routes; Y adds a route in the same directory without D. Exempt: D was rolled
    out over write routes only and the new route only reads (a CSRF check does not belong on a new GET route).
    Routes whose methods are not spelled out count as answering any method."""
    rollouts: dict[str, set[str]] = {}   # decorator -> directories where X rolled it out
    x_files: dict[str, set[str]] = {}    # decorator -> files where X rolled it out (for the evidence)
    methods: dict[str, frozenset[str] | None] = {}   # decorator -> methods of the routes that gained it
    for f in x.paths((".py",)):
        if not (f.old_path and f.new_path):
            continue
        before, after = _routes(_show(repo, base, f.old_path)), _routes(_show(repo, x.sha, f.new_path))
        if not before or not after:
            continue
        gained: dict[str, int] = {}
        gained_methods: dict[str, frozenset[str] | None] = {}
        for q, v in after.items():
            if q in before:
                for d in set(v["decos"]) - set(before[q]["decos"]):
                    if _is_control(d):
                        gained[d] = gained.get(d, 0) + 1
                        gained_methods[d] = _any_method(gained_methods.get(d, frozenset()), v["methods"])
        for d, n in gained.items():
            if n >= 2:
                rollouts.setdefault(d, set()).add(str(PurePosixPath(f.new_path).parent))
                x_files.setdefault(d, set()).add(f.new_path)
                methods[d] = _any_method(methods.get(d, frozenset()), gained_methods[d])
    if not rollouts:
        return []
    out: list[dict] = []
    for f in y.paths((".py",)):
        if not f.new_path:
            continue
        after = _routes(_show(repo, y.sha, f.new_path))
        before = _routes(_show(repo, base, f.old_path)) or {}
        for q, v in (after or {}).items():
            if q in before:
                continue
            for d, dirs in rollouts.items():
                if _method_exempt(methods.get(d), v["methods"]):
                    continue      # a write-route control (CSRF) and a new read-only route
                if str(PurePosixPath(f.new_path).parent) in dirs and d not in v["decos"]:
                    out.append(_finding(
                        "control_gap", "high",
                        f"New route `{q}` on {y.name} lacks `@{d}`, which {x.name} added to the existing routes",
                        f"Branch {x.name} protects the existing routes here with `@{d}`; branch {y.name} adds `{q}` "
                        f"without it. After the merge the new route is the only one without the control, and git "
                        f"reports no conflict.",
                        [{"branch": y.name, "file": f.path, "line": v["line"], "text": f"def {_bare(q)}(...)"},
                         {"branch": x.name, "file": ", ".join(sorted(x_files.get(d, {f.path}))[:3]),
                          "text": f"@{d} added to the existing routes"}],
                        "authorization" if SECURITY_WORDS.search(d) else "security_config"))
    return out


# =========================================================================== JS / TS

_JS_EXPORT = re.compile(r"export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|const|let|var|class)\s+([A-Za-z_$][\w$]*)"
                        r"|export\s*\{([^}]*)\}")


def _js_exports(src: str | None) -> set[str]:
    names: set[str] = set()
    for m in _JS_EXPORT.finditer(src or ""):
        if m.group(1):
            names.add(m.group(1))
        else:
            for part in m.group(2).split(","):
                part = part.strip()
                if part:
                    names.add(part.split(" as ")[-1].strip())
    return names


def _crosscheck_js(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    removed: dict[str, str] = {}
    for f in x.paths(JS_EXT):
        old = _js_exports(_show(repo, base, f.old_path))
        new = _js_exports(_show(repo, x.sha, f.new_path))
        for nm in old - new:
            # still exported somewhere else (moved file, re-export)?  then it is not gone
            still = _grep_count(repo, x.sha, rf"export\s+(default\s+)?(async\s+)?(function\*?|const|let|var|class)\s+"
                                rf"{re.escape(nm)}\b|export\s*\{{[^}}]*\b{re.escape(nm)}\b", tuple(f"*{e}" for e in JS_EXT))
            if not still:
                removed[nm] = f.path
    out: list[dict] = []
    if not removed:
        return out
    for f in y.paths(JS_EXT):
        for no, ln in _added_lines_with_numbers(f):
            code = ln.split("//", 1)[0]
            for nm, where in removed.items():
                if re.search(rf"(?<![\w$.]){re.escape(nm)}(?![\w$])", code):
                    sec = bool(SECURITY_WORDS.search(nm))
                    out.append(_finding(
                        "removed_symbol_used", "critical" if sec else "high",
                        f"export `{nm}` is removed on {x.name} but used by new code on {y.name}",
                        f"Branch {x.name} removes the export from {where}; branch {y.name} adds code that uses it.",
                        [{"branch": y.name, "file": f.path, "line": no, "text": ln.strip()[:160]},
                         {"branch": x.name, "file": where, "text": f"export `{nm}` removed"}],
                        "authorization" if sec else None))
    return out


def _js_test_file(path: str) -> bool:
    return bool(re.search(r"(^|/)(__tests__|tests?|spec|e2e|cypress)/|\.(test|spec)\.[cm]?[jt]sx?$", path))


def _control_rollout_js(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    """JS / TS version of _control_rollout (plan step 3.1): X adds control D to >= 2 existing routes (Express /
    Hono / Fastify middleware, NestJS guards and decorators, Next.js wrappers or auth calls); Y adds a route in the
    same scope that answers one of those methods and does not get D (on the route or from a `use(D)` / class
    decorator before it)."""
    rollouts: dict[str, set[str]] = {}
    x_files: dict[str, set[str]] = {}
    methods: dict[str, frozenset[str] | None] = {}
    gained_by_scope: dict[tuple[str, str], int] = {}
    gained_methods: dict[str, frozenset[str] | None] = {}
    for f in x.paths(JS_EXT):
        if not (f.old_path and f.new_path) or _js_test_file(f.new_path):
            continue
        before, after = merge_js.routes(f.old_path, _show(repo, base, f.old_path)), \
            merge_js.routes(f.new_path, _show(repo, x.sha, f.new_path))
        scope = merge_js.route_scope(f.new_path)
        for k, r in (after or {}).items():
            old = (before or {}).get(k)
            if old is None:
                continue
            for d in set(r.controls) - set(old.controls) - old.inherited:
                gained_by_scope[(d, scope)] = gained_by_scope.get((d, scope), 0) + 1
                x_files.setdefault(d, set()).add(f.new_path)
                gained_methods[d] = _any_method(gained_methods.get(d, frozenset()), r.methods)
    for (d, scope), n in gained_by_scope.items():
        if n >= 2:
            rollouts.setdefault(d, set()).add(scope)
            methods[d] = _any_method(methods.get(d, frozenset()), gained_methods[d])
    if not rollouts:
        return []
    out: list[dict] = []
    for f in y.paths(JS_EXT):
        if not f.new_path or _js_test_file(f.new_path):
            continue
        after = merge_js.routes(f.new_path, _show(repo, y.sha, f.new_path)) or {}
        before = merge_js.routes(f.old_path or f.new_path, _show(repo, base, f.old_path)) or {}
        for k, r in after.items():
            if k in before:
                continue
            for d, scopes in rollouts.items():
                if _method_exempt(methods.get(d), r.methods):
                    continue
                if any(merge_js.in_scope(f.new_path, s) for s in scopes) and d not in r.effective:
                    out.append(_finding(
                        "control_gap", "high",
                        f"New route `{k}` on {y.name} lacks `{d}`, which {x.name} added to the existing routes",
                        f"Branch {x.name} protects the existing routes here with `{d}`; branch {y.name} adds `{k}` "
                        f"without it. After the merge the new route is the only one without the control, and git "
                        f"reports no conflict.",
                        [{"branch": y.name, "file": f.path, "line": r.line, "text": k},
                         {"branch": x.name, "file": ", ".join(sorted(x_files.get(d, {f.path}))[:3]),
                          "text": f"`{d}` added to the existing routes"}],
                        "authorization" if SECURITY_WORDS.search(d) else "security_config"))
    return out


def _signature_js(repo: Path, base: str, x: Side, y: Side) -> list[dict]:
    """X changes the parameters of an exported JS / TS function (more required, or fewer accepted); Y adds a call
    that fits the old signature and not the new one. JS raises no error: the missing argument is `undefined` (an
    owner or role check gets nothing) or an extra one is silently dropped, so the merge breaks quietly."""
    changed: dict[str, dict] = {}
    for f in x.paths(JS_EXT):
        if not (f.old_path and f.new_path) or _js_test_file(f.new_path):
            continue
        old, new = merge_js.signatures(_show(repo, base, f.old_path)), merge_js.signatures(_show(repo, x.sha, f.new_path))
        for nm, o in old.items():
            nw = new.get(nm)
            if nw and (o["required"], o["total"], o["rest"]) != (nw["required"], nw["total"], nw["rest"]):
                changed[nm] = {"old": o, "new": nw, "file": f.path}
    if not changed:
        return []
    out: list[dict] = []
    for f in y.paths(JS_EXT):
        src = _show(repo, y.sha, f.new_path)
        if src is None or _js_test_file(f.new_path or ""):
            continue
        for nm, line, n in merge_js.calls(src, f.added_lines, set(changed)):
            ch = changed[nm]
            if n is None or merge_js.fits(ch["new"], n) or not merge_js.fits(ch["old"], n):
                continue
            ambiguous = _grep_count(repo, y.sha, rf"(function\s*\*?\s*|(const|let|var)\s+){re.escape(nm)}\b",
                                    tuple(f"*{e}" for e in JS_EXT)) > 1
            sec = bool(SECURITY_WORDS.search(nm))
            sev = "medium" if ambiguous or not sec else "high"
            want = (f"{ch['new']['required']}" + (f"-{ch['new']['total']}" if ch['new']['total'] != ch['new']['required'] else "")
                    + ("+" if ch["new"]["rest"] else ""))
            out.append(_finding(
                "signature_mismatch", sev,
                f"`{nm}()` parameters changed on {x.name}; a call added on {y.name} uses the old ones",
                f"Branch {x.name} changed the parameters of `{nm}` ({ch['file']}): it now takes {want} argument(s); the "
                f"call branch {y.name} adds passes {n}. JavaScript raises no error: a missing argument is `undefined`, "
                f"an extra one is dropped, so the code runs with the wrong values."
                + (f" `{nm}` is defined more than once in the repo, so this call may be to another one." if ambiguous else ""),
                [{"branch": y.name, "file": f.path, "line": line, "text": _line(src, line)},
                 {"branch": x.name, "file": ch["file"], "text": f"`{nm}` parameters changed"}],
                "authorization" if sec else None))
    return out


def _added_lines_with_numbers(f: FilePatch):
    no = 0
    in_hunk = False     # `+++x` inside a hunk is an added `++x` line, only before the first `@@` is it a header
    for ln in f.text.split("\n"):
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", ln)
        if m:
            no = int(m.group(1))
            in_hunk = True
        elif not in_hunk:
            continue
        elif ln.startswith("+"):
            yield no, ln[1:]
            no += 1
        elif ln.startswith(" "):
            no += 1


# =========================================================================== present state (plan step 21.1)

_BUILTINS = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__spec__", "__loader__", "__package__",
                                  "__builtins__", "__path__", "__annotations__", "__dict__", "__module__",
                                  "__qualname__", "__class__", "__debug__", "__all__"}


def _tables(t):
    yield t
    for c in t.get_children():
        yield from _tables(c)


def undefined_names(src: str, lines: set[int]) -> list[tuple[int, str]]:
    """(line, name) for every name loaded on `lines` that no scope of the file binds and that is not a builtin. Kept
    conservative: a name bound anywhere in the file counts as defined, and a file with `import *` is skipped."""
    try:
        tree = ast.parse(src)
        top = symtable.symtable(src, "<head>", "exec")
    except (SyntaxError, ValueError, RecursionError):
        return []
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names):
            return []
    bound: set[str] = set()
    for t in _tables(top):
        for sym in t.get_symbols():
            if sym.is_assigned() or sym.is_imported() or sym.is_parameter() or sym.is_namespace():
                bound.add(sym.get_name())
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.lineno in lines \
                and n.id not in bound and n.id not in _BUILTINS:
            out.append((n.lineno, n.id))
    return sorted(set(out))


def _writes(methods: frozenset[str] | None) -> bool:
    return methods is None or not methods <= SAFE_METHODS


def _present_python(repo: Path, base: str, b: Side) -> list[dict]:
    out: list[dict] = []
    for f in b.paths((".py",)):
        if not f.new_path:
            continue
        src = _show(repo, b.sha, f.new_path)
        if src is None:
            continue
        added = {no for no, _t in _added_lines_with_numbers(f)}
        for no, name in undefined_names(src, added):
            out.append(_finding(
                "stale_reference", "critical" if SECURITY_WORDS.search(name) else "high",
                f"`{name}` is used on {b.name} but no longer defined",
                f"Line {no} of {f.new_path} uses `{name}`, which the file at the head of {b.name} neither defines nor "
                f"imports, and which is not a builtin. Typical cause: another change renamed or removed it and was "
                f"merged first. The line raises NameError when it runs.",
                [{"branch": b.name, "file": f.new_path, "line": no, "text": _line(src, no)}]))
        head = _routes(src)
        before = (_routes(_show(repo, base, f.old_path)) if f.old_path else {}) or {}
        if not head:
            continue
        existing = [v for q, v in head.items() if q in before and _writes(v["methods"])]
        for q, v in head.items():
            if q in before or not _writes(v["methods"]):
                continue
            mine = {d for d in v["decos"] if _is_control(d)}
            missing: dict[str, str] = {}
            groups = [("every other write route in this file", existing)] + [
                (f"every other write route here with `@{c}`", [e for e in existing if c in e["decos"]]) for c in sorted(mine)]
            for label, group in groups:
                if len(group) < 2:
                    continue
                common = set.intersection(*[{d for d in e["decos"] if _is_control(d)} for e in group])
                for d in sorted(common - mine):
                    missing.setdefault(d, label)
            for d, label in missing.items():
                out.append(_finding(
                    "control_gap", "high",
                    f"New route `{q}` on {b.name} lacks `@{d}`, which {label} has",
                    f"In {f.new_path} at the head of {b.name}, {label} carries `@{d}`; the new write route `{q}` does "
                    f"not. Often the control was added on the base branch after this branch started.",
                    [{"branch": b.name, "file": f.new_path, "line": v["line"], "text": f"def {_bare(q)}(...)"}],
                    "authorization" if SECURITY_WORDS.search(d) else "security_config"))
    return out


_JS_NAMED_IMPORT = re.compile(r"""^\s*import\s+(?:type\s+)?(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*['"](\.{1,2}/[^'"]+)['"]""")
_JS_DECL_EXPORT = re.compile(r"export\s+(?:declare\s+)?(?:default\s+)?(?:abstract\s+)?(?:async\s+)?"
                             r"(?:function\*?|const|let|var|class|interface|type|enum|namespace)\s+([A-Za-z_$][\w$]*)")
_JS_RESOLVE = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx")


def _present_js(repo: Path, b: Side) -> list[dict]:
    out: list[dict] = []
    for f in b.paths(JS_EXT):
        if not f.new_path:
            continue
        folder = PurePosixPath(f.new_path).parent
        for no, text in _added_lines_with_numbers(f):
            m = _JS_NAMED_IMPORT.match(text)
            if not m:
                continue
            target = str(PurePosixPath(*(folder / m.group(2)).parts)).replace("\\", "/")
            parts: list[str] = []
            for seg in target.split("/"):          # normalise ".." without touching the file system
                if seg == "..":
                    if parts:
                        parts.pop()
                elif seg not in ("", "."):
                    parts.append(seg)
            target = "/".join(parts)
            src = next((x for x in (_show(repo, b.sha, target + e) for e in _JS_RESOLVE) if x is not None), None)
            if src is None or re.search(r"export\s*\*", src):
                continue
            exports = _js_exports(src) | set(_JS_DECL_EXPORT.findall(src))   # TS: interface, type, enum too
            for part in m.group(1).split(","):
                name = part.strip().removeprefix("type ").split(" as ")[0].strip()
                if name and name != "default" and name not in exports:
                    out.append(_finding(
                        "stale_reference", "critical" if SECURITY_WORDS.search(name) else "high",
                        f"`{name}` is imported on {b.name} but `{m.group(2)}` no longer exports it",
                        f"Line {no} of {f.new_path} imports `{name}` from `{m.group(2)}`, which at the head of "
                        f"{b.name} does not export it. Typical cause: another change renamed or removed it and was "
                        f"merged first.",
                        [{"branch": b.name, "file": f.new_path, "line": no, "text": text.strip()[:200]}]))
    return out


# =========================================================================== the merge result

def _top_counts(src: str | None) -> dict[str, int]:
    c: dict[str, int] = {}
    try:
        for n in ast.parse(src or "").body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                c[n.name] = c.get(n.name, 0) + 1
    except (SyntaxError, ValueError):
        pass
    return c


def _merged_python(repo: Path, base: str, a: Side, b: Side, merged: str) -> list[dict]:
    out: list[dict] = []
    paths = {f.new_path for s in (a, b) for f in s.paths((".py",)) if f.new_path}
    for p in sorted(paths):
        m = _show(repo, merged, p)
        if m is None:
            continue
        sa, sb = _show(repo, a.sha, p), _show(repo, b.sha, p)
        if py_defs(m) is None:
            if py_defs(sa) is not None and py_defs(sb) is not None:
                out.append(_finding("syntax_error", "critical", f"`{p}` does not parse after the merge",
                                    "Each branch parses alone; the merged text is not valid Python.",
                                    [{"file": p, "text": "SyntaxError in the merge result"}]))
            continue
        before = [_top_counts(s) for s in (_show(repo, base, p), sa, sb)]
        for nm, n in _top_counts(m).items():
            if n >= 2 and max(c.get(nm, 0) for c in before) <= 1:
                sec = bool(SECURITY_WORDS.search(nm))
                out.append(_finding(
                    "duplicate_definition", "high" if sec else "medium",
                    f"`{nm}` is defined twice in `{p}` after the merge",
                    "Both branches added a definition with this name. Python keeps only the last one, so one "
                    "branch's version silently disappears (no conflict, no error).",
                    [{"file": p, "text": f"`{nm}` defined {n} times"}], "authorization" if sec else None))
    return out


def _tests_on(repo: Path, rev: str, cmd: list[str], timeout: int) -> tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix="ci-merge-", ignore_cleanup_errors=True) as tmp:
        wt = Path(tmp) / "wt"
        _git(repo, "worktree", "add", "--detach", str(wt), rev)
        try:
            return run_cmd(cmd, wt, timeout)
        finally:
            _git(repo, "worktree", "remove", "--force", str(wt), check=False)


# =========================================================================== entry point

def check_merge(repo: str | Path, ref_a: str, ref_b: str, *, model: str = "none", settings: Settings | None = None,
                test_cmd: str | None = None, test_timeout: int = 900, present_state: bool = False) -> dict:
    """Compare two branches that are about to be merged. Returns the report (see module docstring). `present_state`:
    A is the base branch now and B the pull request; B's head is also checked on its own (plan step 21.1)."""
    from .engine import assess_change  # late import: the engine pulls in the model code

    repo = Path(repo)
    s = settings or load_settings()
    sha_a = _git(repo, "rev-parse", "--verify", "--quiet", f"{ref_a}^{{commit}}").stdout.strip()
    sha_b = _git(repo, "rev-parse", "--verify", "--quiet", f"{ref_b}^{{commit}}").stdout.strip()
    mb = _git(repo, "merge-base", sha_a, sha_b, check=False)
    base = mb.stdout.strip()
    if mb.returncode != 0 or not base:
        raise MergeCheckError("the branches share no history")
    a = Side("A", ref_a, sha_a, Change.from_git(repo, base, sha_a, f"A:{ref_a}"))
    b = Side("B", ref_b, sha_b, Change.from_git(repo, base, sha_b, f"B:{ref_b}"))
    report: dict = {"base": base, "a": {"ref": ref_a, "sha": sha_a}, "b": {"ref": ref_b, "sha": sha_b},
                    "files": {"a": [f.path for f in a.change.files], "b": [f.path for f in b.change.files]},
                    "clean_merge": None, "conflicts": [], "findings": [], "notes": []}

    findings: list[dict] = []
    dj = _Django(repo)
    for x, y in ((a, b), (b, a)):
        findings += _control_rollout_django(repo, base, x, y, dj)
        findings += _crosscheck_python(repo, base, x, y)
        findings += _control_rollout(repo, base, x, y)
        findings += _crosscheck_js(repo, base, x, y)
        findings += _control_rollout_js(repo, base, x, y)
        findings += _signature_js(repo, base, x, y)
    if present_state:
        findings += _present_python(repo, base, b)
        findings += _present_js(repo, b)

    mt = _git(repo, "merge-tree", "--write-tree", "--name-only", "--no-messages", sha_a, sha_b, check=False)
    merged = None
    if mt.returncode == 0:
        report["clean_merge"] = True
        tree = mt.stdout.split("\n", 1)[0].strip()
        # an unreferenced commit object (git gc removes it); no branch or checkout is touched
        merged = _git(repo, "commit-tree", tree, "-p", sha_a, "-p", sha_b, "-m", "change-intel merge preview",
                      env=BOT_IDENTITY).stdout.strip()
        report["merged_sha"] = merged
    elif mt.returncode == 1:
        report["clean_merge"] = False
        report["conflicts"] = [ln for ln in mt.stdout.split("\n")[1:] if ln.strip()]
        report["notes"].append("textual conflicts: git already blocks this merge; the checks ran on the two "
                               "branches only, not on a merge result")
    else:
        report["notes"].append(f"git merge-tree failed (git 2.38+ needed): {mt.stderr.strip()[:200]}")

    if merged:
        findings += _merged_python(repo, base, a, b, merged)
        risks: dict[str, str] = {}
        cats: dict[str, set] = {}
        for name, rev in (("a", sha_a), ("b", sha_b), ("merged", merged)):
            asm, _ = assess_change(Change.from_git(repo, base, rev, name), model, s)
            risks[name] = asm["risk_level"]
            # areas from the deterministic signals only: the model's category list varies from call to call, and a
            # "new" model category on the same risk fired on 15 of 135 clean / real pairs (live suite, 19 Nov)
            cats[name] = {s["category"] for s in asm.get("signals", []) if not s.get("hint")}
        report["risk"] = risks
        alone = max_risk(risks["a"], risks["b"])
        new_cats = cats["merged"] - cats["a"] - cats["b"]
        if risk_rank(risks["merged"]) > risk_rank(alone) or new_cats:
            findings.append(_finding(
                "emergent_risk", "high" if risk_rank(risks["merged"]) >= risk_rank("high") else "medium",
                "The combined change is riskier than either branch alone",
                f"Risk: A {risks['a']}, B {risks['b']}, merged {risks['merged']}"
                + (f"; security areas only in the merge: {', '.join(sorted(new_cats))}" if new_cats else ""),
                [{"file": "(merge result)", "text": f"risk {risks['merged']}"}]))
        if test_cmd:
            cmd = split_cmd(test_cmd)
            rc_m, out_m = _tests_on(repo, merged, cmd, test_timeout)
            report["tests"] = {"command": test_cmd, "merged": rc_m}
            if rc_m != 0:
                rc_a, _ = _tests_on(repo, sha_a, cmd, test_timeout)
                rc_b, _ = _tests_on(repo, sha_b, cmd, test_timeout)
                report["tests"].update({"a": rc_a, "b": rc_b})
                alone_ok = rc_a == 0 and rc_b == 0
                why = ("Each branch passes the tests alone; the merge result does not." if alone_ok else
                       "The tests also fail on at least one branch alone, so this is not only a merge problem.")
                findings.append(_finding(
                    "tests_fail_after_merge", "high" if alone_ok else "medium",
                    "Tests fail on the merge result" + (" but pass on both branches" if alone_ok else ""),
                    f"{why} Output (last lines):\n{out_m[-1500:]}", [{"file": "(tests)", "text": test_cmd}]))

    uniq: dict[tuple, dict] = {}
    for f in findings:   # one per (kind, title): the same problem can be seen on several lines
        uniq.setdefault((f["kind"], f["title"]), f)
    findings = sorted(uniq.values(), key=lambda f: -risk_rank(f["severity"]))
    top = "none"
    for f in findings:
        top = max_risk(top, f["severity"])
    report.update({
        "findings": findings,
        "risk_level": top,
        "human_review": risk_rank(top) >= risk_rank("medium") or report["clean_merge"] is False,
        # added on top of the baseline, never instead of it
        "required_tests": ["full_test_suite_on_merge_result"] if findings else [],
        "verdict": ("block" if risk_rank(top) >= risk_rank("high")
                    else "review" if findings or report["clean_merge"] is not True else "ok"),
    })
    return report


def render_text(r: dict) -> str:
    out = [f"merge check {r['a']['ref']} + {r['b']['ref']} (base {r['base'][:10]})",
           f"  clean git merge: {r['clean_merge']}   verdict: {r['verdict']}   risk: {r['risk_level']}"]
    if r.get("risk"):
        out.append("  assessed risk: A {a}, B {b}, merged {merged}".format(**r["risk"]))
    out += [f"  note: {n}" for n in r["notes"]]
    if r["conflicts"]:
        out.append("  conflicts: " + ", ".join(r["conflicts"]))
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
    lines = [f"## Merge check: {r['verdict'].upper()}", "",
             f"`{r['a']['ref']}` + `{r['b']['ref']}` (base `{r['base'][:10]}`). Clean git merge: "
             f"**{r['clean_merge']}**. Risk: **{r['risk_level']}**.", ""]
    if r["conflicts"]:
        lines += ["Conflicting files: " + ", ".join(f"`{c}`" for c in r["conflicts"]), ""]
    if not r["findings"]:
        lines.append("No cross-branch problems found.")
    for f in r["findings"]:
        lines += [f"### [{f['severity']}] {f['title']}", "", f["why"], ""]
        for e in f["evidence"]:
            loc = e.get("file", "") + (f":{e['line']}" if e.get("line") else "")
            lines.append(f"- {e.get('branch', '')} `{loc}` {e.get('text', '')}".rstrip())
        lines.append("")
    if r["required_tests"]:
        lines.append("Run on the merge result, on top of the baseline: " + ", ".join(r["required_tests"]))
    return "\n".join(lines) + "\n"
