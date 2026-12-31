"""Vulnerable functions from an advisory's fix commits (plan step 3.3).

OSV rarely lists the vulnerable functions of a Python or JavaScript package (only Go's database has `symbols`), but
almost every advisory links the commit that fixed it. That commit says exactly which functions changed. This module:

  1. takes the GitHub fix-commit links of an advisory (and of its aliases),
  2. fetches each commit with its parent (`git fetch --depth=2`, public code only, cached on disk),
  3. finds the functions / methods / classes / named statements the fix changed in the package's own source
     (Python by `ast`, JavaScript / TypeScript with the merge check's masking scanner),
  4. walks the package's code at the vulnerable version (the parent commit) backwards: every function, class or
     named statement that refers to a changed one, by name, transitively; a changed method also marks its class.

The result is an over-approximation by name (a name that also means something else widens it), which is the safe
direction: more names can only turn an answer into `reachable`. "Not affected" is allowed only when the analysis is
complete (`complete = True`): every fix commit was fetched, every changed source file is Python or JavaScript in the
package (no C, Cython, Rust ...), every change sits in a named function, class or assignment, and a changed private
function is referred to somewhere (else it may be called through a registry or a string, which a name walk misses).
"""

from __future__ import annotations

import ast
import bisect
import os
import posixpath
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import merge_js, sources

COMMIT_URL = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-f]{40})\b")
TEST_PATH = re.compile(r"(^|/)(tests?|testing|__tests__|spec|specs|e2e|benchmarks?|docs?|examples?|fixtures?)/"
                       r"|(^|/)(test_[^/]*|[^/]*_test\.py|[^/]*\.(test|spec)\.[cm]?[jt]sx?|conftest\.py)$", re.I)
NOT_SOURCE = re.compile(r"\.(md|rst|txt|cfg|ini|toml|ya?ml|json|lock|html?|css|svg|png|gif|in|sh|bat)$|"
                        r"(^|/)(CHANGES|CHANGELOG|HISTORY|NEWS|AUTHORS|LICENSE|README|Makefile|setup\.py|"
                        r"\.github/|\.gitignore)", re.I)
JS_EXT = merge_js.JS_EXT
JS_SKIP = re.compile(r"(^|/)(node_modules|dist|build|coverage|vendor|\.internal-test)/|\.min\.js$|\.d\.ts$")
JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "new", "var", "let", "const",
               "else", "do", "in", "of", "instanceof", "this", "null", "true", "false", "undefined", "void", "delete",
               "throw", "try", "finally", "break", "continue", "case", "default", "class", "extends", "super",
               "import", "export", "from", "as", "async", "await", "yield", "with", "static", "get", "set"}
# built-in globals: a package that aliases one (`var Array = context.Array`) must not chain every user of it
JS_GLOBALS = {"Array", "Object", "String", "Number", "Boolean", "RegExp", "Math", "Date", "Error", "TypeError",
              "RangeError", "SyntaxError", "Symbol", "Map", "Set", "WeakMap", "WeakSet", "Promise", "JSON", "Function",
              "Reflect", "Proxy", "Buffer", "Uint8Array", "ArrayBuffer", "DataView", "Infinity", "NaN", "isNaN",
              "isFinite", "parseInt", "parseFloat", "setTimeout", "clearTimeout", "console", "process", "global",
              "globalThis", "window", "self", "root", "context", "require", "module", "exports", "undefined"}
# `x.length`, `fn.call(...)`: a property access with one of these names is the language's own, not the package's
JS_BUILTIN_PROPS = {"length", "prototype", "constructor", "call", "apply", "bind", "push", "pop", "shift", "unshift",
                    "slice", "splice", "concat", "join", "indexOf", "lastIndexOf", "charAt", "charCodeAt", "toString",
                    "valueOf", "hasOwnProperty", "test", "exec", "replace", "split", "substr", "substring",
                    "toLowerCase", "toUpperCase", "trim", "source", "flags", "lastIndex", "then", "catch", "message",
                    "stack", "name", "next", "done", "default", "__proto__"}
MAX_COMMITS = 30
MAX_SOURCE_BYTES = 8_000_000
FETCH_TIMEOUT = 120


def cache_dir() -> Path:
    base = os.environ.get("CHANGE_INTEL_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "change-intel")
    return Path(base) / "fix-commits"


def fix_commits(advisories: list[dict]) -> list[tuple[str, str]]:
    """(owner/repo, sha) for every GitHub commit link in the advisories' references (deduplicated, in order)."""
    out: list[tuple[str, str]] = []
    for a in advisories:
        for url in a.get("refs", []):
            m = COMMIT_URL.match(url)
            if m:
                key = (f"{m.group(1)}/{m.group(2)}".removesuffix(".git").lower(), m.group(3))
                if key not in out:
                    out.append(key)
    return out


# =========================================================================== git

def _git(repo: Path, *args: str, timeout: int = 60, input: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=timeout, input=input,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


def fetch(owner_repo: str, shas: list[str], root: Path | None = None) -> tuple[Path | None, set[str], str | None]:
    """Fetch the commits and their parents into a cached bare repository. Returns (repo, fetched shas, error)."""
    root = root or cache_dir()
    d = root / owner_repo.replace("/", "__")
    if not (d / "HEAD").exists():
        d.mkdir(parents=True, exist_ok=True)
        r = _git(d, "init", "-q", "--bare")
        if r.returncode:
            return None, set(), "git init failed"
    have = {s for s in shas if _git(d, "cat-file", "-e", f"{s}^{{commit}}").returncode == 0
            and _git(d, "cat-file", "-e", f"{s}^^{{commit}}").returncode == 0}
    need = [s for s in shas if s not in have]
    err = None
    if need:
        try:
            r = _git(d, "fetch", "-q", "--depth=2", "--no-tags", sources.github_repo(owner_repo), *need,
                     timeout=FETCH_TIMEOUT)
            if r.returncode:
                err = r.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["fetch failed"]
                err = err[0][:200]
        except subprocess.TimeoutExpired:
            err = "fetch timed out"
        have |= {s for s in need if _git(d, "cat-file", "-e", f"{s}^{{commit}}").returncode == 0
                 and _git(d, "cat-file", "-e", f"{s}^^{{commit}}").returncode == 0}
    return d, have, err


def _tree_files(repo: Path, rev: str) -> list[str]:
    r = _git(repo, "ls-tree", "-r", "-z", "--name-only", rev)
    return [p for p in r.stdout.decode(errors="replace").split("\0") if p]


def _read_many(repo: Path, rev: str, paths: list[str]) -> dict[str, str]:
    if not paths:
        return {}
    r = _git(repo, "cat-file", "--batch", input="".join(f"{rev}:{p}\n" for p in paths).encode(), timeout=120)
    out: dict[str, str] = {}
    data, i = r.stdout, 0
    for p in paths:
        nl = data.find(b"\n", i)
        if nl < 0:
            break
        head = data[i:nl].split()
        if len(head) < 3 or head[1] == b"missing":
            i = nl + 1
            continue
        size = int(head[2])
        out[p] = data[nl + 1:nl + 1 + size].decode("utf-8", errors="replace")
        i = nl + 1 + size + 1
    return out


@dataclass
class FileChange:
    old: set[int] = field(default_factory=set)       # old lines removed or changed
    new: set[int] = field(default_factory=set)       # new lines added
    inserts: set[int] = field(default_factory=set)   # old lines after which something was only inserted
    pairs: list[tuple[int, int]] = field(default_factory=list)   # (old, new) at the same place in one hunk
    status: str = "modified"                         # modified | added | deleted


def _changed_lines(repo: Path, sha: str) -> dict[str, FileChange]:
    """path -> what the commit changed in it. A deleted file keeps its old path and all its removed lines (a fix that
    moves the vulnerable function elsewhere still marks it changed)."""
    r = _git(repo, "diff", "--unified=0", "--no-renames", "--no-color", f"{sha}^", sha)
    out: dict[str, FileChange] = {}
    cur: str | None = None
    old_path: str | None = None
    in_header = False
    for ln in r.stdout.decode(errors="replace").splitlines():
        if ln.startswith("diff --git "):
            cur, old_path, in_header = None, None, True
            continue
        if in_header:       # `---` / `+++` are headers only before the first hunk (`---x` inside one is code)
            if ln.startswith("--- "):
                p = ln[4:].strip()
                old_path = p[2:] if p.startswith("a/") else None
            elif ln.startswith("+++ "):
                p = ln[4:].strip()
                if p.startswith("b/"):
                    cur = p[2:]
                    out.setdefault(cur, FileChange()).status = "added" if old_path is None else "modified"
                elif old_path:
                    cur = old_path
                    out.setdefault(cur, FileChange()).status = "deleted"
            if not ln.startswith("@@"):
                continue
            in_header = False
        if ln.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", ln)
            if not m:
                continue
            o, oc, n, nc = int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)
            fc = out.setdefault(cur, FileChange())
            if oc:
                fc.old.update(range(o, o + oc))
            else:
                fc.inserts.add(o)
            fc.new.update(range(n, n + nc))
            fc.pairs += [(o + i, n + i) for i in range(min(oc, nc))]
    return out


# =========================================================================== code graph

@dataclass
class Node:
    id: str
    name: str | None          # the bare name others use to refer to it (None: an unnamed module statement)
    file: str
    start: int                # line span (1-based, inclusive)
    end: int
    cls: str | None = None    # for a method: the id of its class
    refs: set[str] = field(default_factory=set)
    wrapper: bool = False     # a JS function that wraps a whole library (module scope)
    private: bool = False     # a JS module's own top-level name: only its own file can refer to it
    # names a Python function uses only inside `if <param> is None:` (the fallback when a caller leaves the parameter
    # out): name -> (parameter, its position or None). PyYAML 5.3.1's `load` uses FullLoader only there.
    fallback: dict[str, tuple[str, int | None]] = field(default_factory=dict)
    # how this node calls each name: [(per positional argument `_given`, ((keyword, `_given`), ...), has *args /
    # **kwargs)]; a name it also uses
    # without calling it is in `uncalled`
    calls: dict[str, list[tuple[tuple, tuple, bool]]] = field(default_factory=dict)
    uncalled: set[str] = field(default_factory=set)
    # Python: `Base.name` uses (name -> the Base names) and names used any other way; `Resolver.add_implicit_resolver`
    # is the class's method, not the module function of the same name
    attr_bases: dict[str, set[str]] = field(default_factory=dict)
    bare: set[str] = field(default_factory=set)
    plain: set[str] | None = None    # Python: names used as a plain name (`f(...)`); None = not known (keep edges)
    bases: list[str] = field(default_factory=list)    # Python class: the names of its base classes


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    by_file: dict[str, list[Node]] = field(default_factory=dict)
    unparsed: list[str] = field(default_factory=list)
    lines: dict[str, list[str]] = field(default_factory=dict)     # masked source lines, for changes outside nodes
    py_defs: set[str] = field(default_factory=set)       # Python: top-level class / function names
    py_assigned: set[str] = field(default_factory=set)   # Python: names some module assigns (could hold None)

    def text(self, file: str, line: int) -> str:
        ls = self.lines.get(file, [])
        return ls[line - 1].strip() if 0 < line <= len(ls) else ""

    def add(self, n: Node) -> None:
        self.nodes[n.id] = n
        self.by_file.setdefault(n.file, []).append(n)

    def innermost(self, file: str, line: int) -> Node | None:
        best = None
        for n in self.by_file.get(file, []):
            if n.start <= line <= n.end and (best is None or n.end - n.start <= best.end - best.start):
                best = n
        return best


def _names_in(node: ast.AST, skip: tuple[type, ...]) -> set[str]:
    out: set[str] = set()
    stack = [node]
    while stack:
        x = stack.pop()
        for c in ast.iter_child_nodes(x):
            if isinstance(c, skip):
                for d in getattr(c, "decorator_list", []):
                    stack.append(d)
                if isinstance(c, ast.ClassDef):
                    stack.extend(c.bases)
                continue
            if isinstance(c, ast.Name):
                out.add(c.id)
            elif isinstance(c, ast.Attribute):
                out.add(c.attr)
            elif isinstance(c, ast.alias):
                out.add(c.name.rsplit(".", 1)[-1])
            stack.append(c)
    return out


DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _py_locals(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Parameters and names the function assigns (minus `global` / `nonlocal` ones): they shadow module names."""
    a = fn.args
    names = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
    names |= {x.arg for x in (a.vararg, a.kwarg) if x}
    declared_outer: set[str] = set()
    stack = list(fn.body)
    while stack:
        x = stack.pop()
        if isinstance(x, DEFS):
            continue
        if isinstance(x, (ast.Global, ast.Nonlocal)):
            declared_outer |= set(x.names)
        if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
            names.add(x.id)
        stack.extend(ast.iter_child_nodes(x))
    return names - declared_outer


def _own_nodes(fn: ast.AST):
    """The AST nodes of a function body, without descending into nested functions, classes or lambdas."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        x = stack.pop()
        yield x
        if not isinstance(x, (*DEFS, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(x))


def _py_fallback(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, tuple[str, int | None]]:
    """Names used only in the body of `if P is None:` (not its `else`) for a parameter P that defaults to None and
    that the function never reassigns (`P = pick(P)` could make it None again even when a caller gave one)."""
    a = fn.args
    pos = [*a.posonlyargs, *a.args]
    defaults = dict(zip([x.arg for x in pos][len(pos) - len(a.defaults):], a.defaults))
    defaults.update({k.arg: d for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
    own = list(_own_nodes(fn))
    candidates = {k for k, d in defaults.items() if isinstance(d, ast.Constant) and d.value is None}
    blocks: dict[str, list[ast.stmt]] = {}
    inside: set[int] = set()
    for x in own:
        if (isinstance(x, ast.If) and isinstance(x.test, ast.Compare) and len(x.test.ops) == 1
                and isinstance(x.test.ops[0], ast.Is) and isinstance(x.test.left, ast.Name)
                and x.test.left.id in candidates and isinstance(x.test.comparators[0], ast.Constant)
                and x.test.comparators[0].value is None):
            blocks.setdefault(x.test.left.id, []).extend(x.body)
            inside |= {id(y) for b in x.body for y in ast.walk(b)}
    # a parameter assigned outside its own `if P is None:` blocks may be None again when a caller gave one
    stored = {x.id for x in own if id(x) not in inside and isinstance(x, ast.Name)
              and isinstance(x.ctx, (ast.Store, ast.Del))}
    stored |= {n for x in own if isinstance(x, (ast.Global, ast.Nonlocal)) for n in x.names}
    blocks = {k: v for k, v in blocks.items() if k not in stored}
    inside = {id(y) for body in blocks.values() for b in body for y in ast.walk(b)}
    if not blocks:
        return {}
    outside: set[str] = set()
    for x in ast.walk(fn):
        if id(x) in inside:
            continue
        if isinstance(x, ast.Name):
            outside.add(x.id)
        elif isinstance(x, ast.Attribute):
            outside.add(x.attr)
    index = {x.arg: i for i, x in enumerate(pos)}
    out: dict[str, tuple[str, int | None]] = {}
    for param, body in blocks.items():
        for name in _names_in(ast.Module(body=body, type_ignores=[]), ()) - outside - {param}:
            out.setdefault(name, (param, index.get(param)))
    return out


def _given(arg: ast.expr, local: set[str]) -> bool | str:
    """Is this argument certainly not None? True for a literal other than None; for a name or `mod.Name`, the name
    (decided later: certain only when it is a class or function the package defines); False for anything else: a
    parameter or local variable of the caller (`def wrap(s, Loader=None): return load(s, Loader)`), `self.x`, a call
    result or a conditional can all be None."""
    if isinstance(arg, ast.Constant):
        return arg.value is not None
    if isinstance(arg, (ast.List, ast.Tuple, ast.Dict, ast.Set, ast.JoinedStr, ast.Lambda)):
        return True
    if isinstance(arg, ast.Name):
        return arg.id if arg.id not in local else False
    if isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name) and arg.value.id not in local \
            and arg.value.id not in ("self", "cls"):
        return arg.attr
    return False


def _py_calls(fn: ast.AST) -> tuple[dict[str, list[tuple[tuple, tuple, bool]]], set[str]]:
    """How `fn` calls each name: [(for each positional argument: certainly not None, keywords given a value that is
    certainly not None, has *args / **kwargs)], and the names it uses without calling them."""
    local = _py_locals(fn) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) else set()
    calls: dict[str, list[tuple[tuple, tuple, bool]]] = {}
    funcs: set[int] = set()
    for x in ast.walk(fn):
        if isinstance(x, ast.Call) and isinstance(x.func, (ast.Name, ast.Attribute)):
            name = x.func.id if isinstance(x.func, ast.Name) else x.func.attr
            star = any(isinstance(a, ast.Starred) for a in x.args) or any(k.arg is None for k in x.keywords)
            calls.setdefault(name, []).append((tuple(_given(a, local) for a in x.args if not isinstance(a, ast.Starred)),
                                               tuple((k.arg, _given(k.value, local)) for k in x.keywords if k.arg),
                                               star))
            funcs.add(id(x.func))
    uncalled = {(x.id if isinstance(x, ast.Name) else x.attr) for x in ast.walk(fn)
                if isinstance(x, (ast.Name, ast.Attribute)) and id(x) not in funcs}
    return calls, uncalled


def _py_uses(node: ast.AST) -> tuple[dict[str, set[str]], set[str], set[str]]:
    """(`Base.name` uses: name -> bases, names used any other way), outside nested definitions (as `_names_in`)."""
    bases: dict[str, set[str]] = {}
    bare: set[str] = set()
    plain: set[str] = set()
    stack = [node]
    while stack:
        x = stack.pop()
        for c in ast.iter_child_nodes(x):
            if isinstance(c, DEFS) and c is not node:
                stack.extend(getattr(c, "decorator_list", []))
                if isinstance(c, ast.ClassDef):
                    stack.extend(c.bases)
                continue
            if isinstance(c, ast.Attribute):
                if isinstance(c.value, ast.Name):
                    bases.setdefault(c.attr, set()).add(c.value.id)
                else:
                    bare.add(c.attr)
            elif isinstance(c, ast.Name):
                bare.add(c.id)
                plain.add(c.id)
            elif isinstance(c, ast.alias):
                bare.add(c.name.rsplit(".", 1)[-1])
            stack.append(c)
    return bases, bare, plain


def py_graph(files: dict[str, str], g: Graph | None = None) -> Graph:
    g = g or Graph()
    for path, src in files.items():
        g.lines[path] = src.splitlines()
        try:
            tree = ast.parse(src)
        except (SyntaxError, ValueError):
            g.unparsed.append(path)
            continue

        def visit(body, prefix: str, cls_id: str | None) -> None:
            for st in body:
                if isinstance(st, DEFS):
                    nid = f"{path}:{prefix}{st.name}"
                    start = min([st.lineno] + [d.lineno for d in st.decorator_list])
                    n = Node(nid, st.name, path, start, st.end_lineno or st.lineno, cls_id)
                    if isinstance(st, ast.ClassDef):
                        n.cls = None
                        n.refs = _names_in(ast.Module(body=[s for s in st.body if not isinstance(s, DEFS)],
                                                      type_ignores=[]), DEFS) | {
                            x for b in [*st.bases, *st.keywords, *st.decorator_list] for x in _names_in(
                                ast.Expression(body=b.value if isinstance(b, ast.keyword) else b), DEFS)}
                        for b in st.bases:
                            if isinstance(b, ast.Name):
                                n.refs.add(b.id)
                            elif isinstance(b, ast.Attribute):
                                n.refs.add(b.attr)
                        n.bare = set(n.refs)          # not split by use: every edge is kept
                        n.bases = [b.id if isinstance(b, ast.Name) else b.attr for b in st.bases
                                   if isinstance(b, (ast.Name, ast.Attribute))]
                        g.add(n)
                        visit(st.body, prefix + st.name + ".", nid)
                    else:
                        n.refs = _names_in(st, DEFS) - _py_locals(st)
                        n.calls, n.uncalled = _py_calls(st)
                        n.attr_bases, n.bare, n.plain = _py_uses(st)
                        if cls_id is None:
                            n.fallback = {k: v for k, v in _py_fallback(st).items() if k in n.refs}
                        g.add(n)
                        visit(st.body, prefix + st.name + ".", None)
                elif prefix == "":
                    targets: list[str] = []
                    if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                        tl = st.targets if isinstance(st, ast.Assign) else [st.target]
                        for t in tl:
                            for x in ast.walk(t):
                                if isinstance(x, ast.Name):
                                    targets.append(x.id)
                        g.py_assigned.update(targets)
                    elif isinstance(st, ast.ImportFrom) and st.level:      # re-export inside the package
                        for al in st.names:
                            if al.asname and al.asname != al.name:
                                g.add(Node(f"{path}:{al.asname}@{st.lineno}", al.asname, path, st.lineno,
                                           st.end_lineno or st.lineno, refs={al.name}))
                        continue
                    elif isinstance(st, (ast.Import, ast.ImportFrom)):
                        continue
                    refs = _names_in(st, DEFS)
                    owner = _owner(st)
                    if not targets and owner and owner in top_defs:
                        targets = [owner]     # `Cls.add_constructor(...)`, `Cls.attr = ...`: changes what Cls does
                    bases, bare, plain = _py_uses(st)
                    if targets:
                        for t in targets:
                            g.add(Node(f"{path}:{t}@{st.lineno}", t, path, st.lineno, st.end_lineno or st.lineno,
                                       refs=refs - {t}, attr_bases=bases, bare=bare, plain=plain))
                    else:
                        g.add(Node(f"{path}:<stmt>@{st.lineno}", None, path, st.lineno, st.end_lineno or st.lineno,
                                   refs=refs, attr_bases=bases, bare=bare, plain=plain))

        top_defs = {st.name for st in tree.body if isinstance(st, DEFS)}
        g.py_defs |= top_defs
        visit(tree.body, "", None)
    return g


def _owner(st: ast.stmt) -> str | None:
    """The root name a module-level statement acts on: `X.f(...)` or `X.a = ...` or `X.a.b(...)` -> X."""
    x = st.value if isinstance(st, ast.Expr) else (st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1
                                                     else None)
    if isinstance(x, ast.Call):
        x = x.func
    if not isinstance(x, ast.Attribute):
        return None
    while isinstance(x, ast.Attribute):
        x = x.value
    return x.id if isinstance(x, ast.Name) else None


_JS_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_JS_FUNC = re.compile(r"\b(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(")
_JS_ASSIGN = re.compile(r"(?:\b(?:var|let|const)\s+|(?<![\w$.])(?:exports|module\.exports|[A-Za-z_$][\w$]*)\s*\.\s*)?"
                        r"([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]{1,60})?=(?![=>])\s*")
_JS_METHOD = re.compile(r"^[ \t]*(?:(?:static|async|get|set|public|private|protected)\s+)*([A-Za-z_$][\w$]*)\s*\(", re.M)
_JS_CLASS = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)[^{]*\{")


_MEMBER_OWNER = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?:\s*\.\s*prototype)?\s*\.\s*[A-Za-z_$][\w$]*\s*=\s*$")


def _stmt_end(m: str, i: int, comma: bool = False) -> int:
    """End of the expression starting at i: `;`, a closing bracket, a line end that does not continue, or (for one
    declarator of `var a = 1, b = 2`) a top-level comma."""
    depth = 0
    for j in range(i, len(m)):
        c = m[j]
        if comma and c == "," and depth == 0:
            return j
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif c == ";" and depth == 0:
            return j
        elif c == "\n" and depth == 0 and m[i:j].strip() and not re.search(r"[=+\-*/,.(&|?:]\s*$", m[i:j]):
            nxt = m[j + 1:j + 40].lstrip()
            if not nxt.startswith((".", "?", ":", "+", "-", "*", "/", "&", "|", ",")):
                return j
    return len(m)


def _mod_key(path: str) -> str:
    """`package/lib/response.js` -> `<mod:lib/response>` (the npm tarball's `package/` prefix and `/index` dropped)."""
    p = re.sub(r"^package/", "", path)
    p = re.sub(r"\.(?:[cm]?[jt]sx?)$", "", p)
    p = re.sub(r"/index$", "", p)
    return f"<mod:{p}>"


def _main_file(files: dict[str, str]) -> str | None:
    import json
    for pj in ("package.json", "package/package.json"):
        if pj in files:
            try:
                main = json.loads(files[pj]).get("main") or "index.js"
            except (ValueError, AttributeError):
                main = "index.js"
            base = pj[: -len("package.json")]
            main = re.sub(r"^\./", "", str(main))
            for cand in (main, main + ".js", main.rstrip("/") + "/index.js"):
                if base + cand in files:
                    return base + cand
    for cand in ("index.js", "package/index.js"):
        if cand in files:
            return cand
    return None


_REQUIRE = re.compile(r"""\brequire\(\s*(['"])(\.{1,2}/[^'"]*)\1\s*\)|\bfrom\s+(['"])(\.{1,2}/[^'"]*)\3""")


def js_graph(files: dict[str, str], package: str, g: Graph | None = None) -> Graph:
    """Functions, methods, classes and named assignments of JS / TS files, with the identifiers in each (nested
    function bodies belong to the nested node). A file's export (`module.exports = ...`, `export default`) is a node
    named `<mod:path>`; `require('./x')` / `import ... from './x'` refers to it. The package's main file's export is
    named after the package, which is how a project that calls `require(pkg)(...)` refers to it."""
    g = g or Graph()
    main = _main_file(files)
    for path, src in files.items():
        if not path.endswith(JS_EXT):
            continue
        package_export = path == main
        export_name = package if package_export else _mod_key(path)
        m, _ = merge_js.mask(src)
        g.lines[path] = m.splitlines()
        line_starts = [0] + [i + 1 for i, c in enumerate(m) if c == "\n"]

        def line(off: int) -> int:
            return bisect.bisect_right(line_starts, off)

        spans: list[tuple[int, int, str | None, str | None]] = []    # (start, end, name, class name)
        fn_spans: set[tuple[int, int]] = set()      # the spans that are functions (not classes or assignments)
        for f in _JS_FUNC.finditer(m):
            p = f.end() - 1
            pc = merge_js._close(m, p)
            b = m.find("{", pc)
            if b < 0:
                continue
            name = f.group(1)
            if not name:      # an anonymous function: named by what it is assigned to
                before = m[max(0, f.start() - 80):f.start()]
                a = re.search(r"(?:module\.exports|export\s+default)\s*=?\s*$|([A-Za-z_$][\w$]*)\s*[:=]\s*"
                              r"(?:[A-Za-z_$][\w$.]*\((?:[^()=;]{0,40},\s*)?)*$", before)
                name = (export_name if a and a.group(1) is None else a.group(1)) if a else None
            spans.append((f.start(), merge_js._close(m, b), name, None))
            fn_spans.add(spans[-1][:2])
        # `module.exports = createApplication`, `export default router`: what the package itself is when a project
        # calls or uses it whole (the export is named after the package)
        for f in re.finditer(r"(?<![\w$.])(?:module\.exports|export\s+default)\s*=?\s*(?!function\b|async\b|class\b|\()"
                             r"(?=[A-Za-z_$])", m):
            spans.append((f.start(), _stmt_end(m, f.end()), export_name, None))
        for f in re.finditer(r"(?:module\.exports\s*=|export\s+default)\s*(?:async\s+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>", m):
            a = m.find("=>", f.start())
            rest = m[a + 2:]
            k = a + 2 + (len(rest) - len(rest.lstrip()))
            end = merge_js._close(m, k) if k < len(m) and m[k] == "{" else _stmt_end(m, k)
            spans.append((f.start(), end, export_name, None))
            fn_spans.add(spans[-1][:2])
        for c in _JS_CLASS.finditer(m):
            b = c.end() - 1
            ce = merge_js._close(m, b)
            spans.append((c.start(), ce, c.group(1), None))
            for mm in _JS_METHOD.finditer(m, b + 1, ce):
                nm = mm.group(1)
                if nm in JS_KEYWORDS:
                    continue
                pc = merge_js._close(m, mm.end() - 1)
                bb = m.find("{", pc)
                if bb < 0 or m[pc + 1:bb].strip() not in ("",) and not m[pc + 1:bb].strip().startswith(":"):
                    continue
                spans.append((mm.start(1), merge_js._close(m, bb), nm, c.group(1)))
                fn_spans.add(spans[-1][:2])
        # a function holding >= 10 named functions is a module wrapper (lodash's `runInContext`, an IIFE with a
        # name): what it declares directly is the package's surface; inside any other function it is a local
        fns = [(s0, e0) for s0, e0, n0, _c in spans if n0 and (s0, e0) in fn_spans]
        named_fn = sorted((s0, e0) for s0, e0 in fns
                          if sum(1 for s1, e1 in fns if s0 < s1 and e1 < e0) < 10)

        def in_named_function(off: int) -> bool:
            return any(s0 < off < e0 for s0, e0 in named_fn)

        for a in _JS_ASSIGN.finditer(m):
            nm = a.group(1)
            if nm in JS_KEYWORDS or nm in ("exports", "prototype"):
                continue
            if in_named_function(a.start()) or nm in JS_GLOBALS:
                continue      # a local variable inside an ordinary function: not part of the package's surface
            head = m[a.start():a.end()].split("=")[0]
            if not re.match(r"\s*(?:var|let|const)\b", head) and "." not in head and \
                    re.search(r",\s*$", m[max(0, a.start() - 40):a.start()]) is None and \
                    any(s0 < a.start() < e0 for s0, e0 in fns):
                continue      # `x = ...` inside a function reassigns a variable, it declares nothing
            rhs = a.end()
            if re.match(r"(?:async\s+)?function\b|(?:async\s+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>", m[rhs:rhs + 200]):
                arrow = re.match(r"(?:async\s+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>\s*", m[rhs:rhs + 400])
                if arrow:
                    k = rhs + arrow.end()
                    end = merge_js._close(m, k) if k < len(m) and m[k] == "{" else _stmt_end(m, k)
                    spans.append((a.start(), end, "module.exports" in m[a.start():rhs] and export_name or nm, None))
                    fn_spans.add(spans[-1][:2])
                continue      # a function expression: _JS_FUNC names it
            name = export_name if re.match(r"module\.exports\s*=", m[a.start():rhs]) else nm
            start = rhs if "." in head and name != package else a.start()   # `obj.name = x`: x is the reference
            decl = re.match(r"(?:var|let|const)\b", m[a.start():rhs]) or re.search(r",\s*$", m[max(0, a.start() - 40):a.start()])
            spans.append((start, _stmt_end(m, rhs, comma=bool(decl)), name, None))
        spans.sort(key=lambda s: (s[0], -s[1]))
        nodes = []
        for i, (s, e, nm, cls) in enumerate(spans):
            n = Node(f"{path}:{nm or '<anon>'}@{s}", nm, path, line(s), line(e), None)
            n.cls = cls       # a class name for now; turned into an id below
            g.add(n)
            nodes.append((s, e, n))
        wrappers = {(s0, e0) for s0, e0 in fns} - set(named_fn)
        for s0, e0, n0 in nodes:
            if (s0, e0) in wrappers and n0.cls is None:
                n0.name, n0.wrapper = None, True    # module scope in disguise: its own code is nobody's reference
        cls_ids = {n.name: n.id for s, e, n in nodes if n.cls is None and any(x[3] == n.name for x in spans)}
        top_ids: dict[str, str] = {}
        for s, e, n in nodes:
            if n.name and n.cls is None:
                top_ids.setdefault(n.name, n.id)
        for s, e, n in nodes:
            if n.cls:
                n.cls = cls_ids.get(n.cls)
            else:
                # `res.location = function ...`, `Foo.prototype.bar = ...`: like a method, it reaches its object
                # (express's `res`, then what exports it), as a method reaches its class
                # only a function defined on the object; `lodash.template = template` just registers an alias
                ow = _MEMBER_OWNER.search(m[max(0, s - 160):s]) if (s, e) in fn_spans else None
                owner = ow.group(1) if ow else None
                n.cls = top_ids.get(owner) if owner and owner != n.name and owner not in JS_KEYWORDS else None
        # In a JS module (require / import / export), a top-level declaration is private to its file: another file
        # reaches it only through what the file exports (`<mod:...>`, exported names). A plain script shares one
        # global scope, so there nothing is private. Methods and `obj.name = ...` properties stay global (they are
        # called on objects across files).
        if re.search(r"\brequire\s*\(|^\s*import\b|\bexport\b|\bmodule\.exports\b|\bexports\.", m, re.M):
            exported = set(re.findall(r"\bexport\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|const|let|var)\s+"
                                      r"([A-Za-z_$][\w$]*)", m))
            exported |= set(re.findall(r"(?<![\w$])(?:module\.)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=", m))
            for blk in re.findall(r"\bexport\s*\{([^}]*)\}|\bmodule\.exports\s*=\s*\{([^}]*)\}", m):
                exported |= set(_JS_IDENT.findall(" ".join(blk))) - JS_KEYWORDS
            for s0, e0, n0 in nodes:
                n0.private = bool(n0.name) and n0.cls is None and n0.name not in exported \
                    and not n0.name.startswith("<mod:") and n0.name != package \
                    and not _MEMBER_OWNER.search(m[max(0, s0 - 160):s0])
        # names declared inside a function (parameters, var / let / const) shadow the package's names of the same
        # spelling: `var includes = arrayIncludes` inside baseUniq is not a reference to lodash's `includes`
        locals_: dict[str, set[str]] = {}
        fn_list = sorted(fn_spans)
        for s0, e0, n0 in nodes:
            if n0.wrapper or s0 >= len(m):
                continue
            names: set[str] = set()
            if (s0, e0) not in fn_spans:
                continue          # an assignment or a class: no parameters, no local scope of its own
            p0 = m.find("(", s0, e0)
            b0 = m.find("{", s0, e0)
            pc0 = merge_js._close(m, p0) if p0 >= 0 else -1
            if 0 <= p0 and (b0 < 0 or p0 < b0) and m[pc0 + 1:pc0 + 80].lstrip().startswith(("=>", "{", ":")):
                for a0, a1 in merge_js.split_args(m, p0 + 1, pc0):
                    head = m[a0:a1].split("=")[0]
                    names |= set(_JS_IDENT.findall(head)) - JS_KEYWORDS
            for d in re.finditer(r"\b(?:var|let|const)\s+", m[s0:e0]):
                st = s0 + d.end()
                inner = next((x0 for x0, x1 in fn_list if s0 < x0 < st < x1), None)
                if inner is not None:
                    continue      # declared in a nested function
                for a0, a1 in merge_js.split_args(m, st, _stmt_end(m, st)):
                    head = m[a0:a1].split("=")[0]
                    names |= set(_JS_IDENT.findall(head)) - JS_KEYWORDS
            locals_[n0.id] = names - {n0.name}
        # identifiers -> innermost span (a sweep with a stack)
        idents = [(x.start(), x.group(0)) for x in _JS_IDENT.finditer(m)
                  if x.group(0) not in JS_KEYWORDS and x.group(0) not in JS_GLOBALS
                  and not (x.group(0) in JS_BUILTIN_PROPS and m[max(0, x.start() - 12):x.start()].rstrip().endswith("."))]
        stack: list[tuple[int, int, Node]] = []
        ni = 0
        for off, word in idents:
            while ni < len(nodes) and nodes[ni][0] <= off:
                while stack and stack[-1][1] < nodes[ni][0]:
                    stack.pop()
                stack.append(nodes[ni])
                ni += 1
            while stack and stack[-1][1] < off:
                stack.pop()
            # an anonymous function's names (a callback, a function another one returns) belong to the nearest named
            # function around it; its parameters and locals still shadow
            shadow: set[str] = set()
            target = None
            for x in reversed(stack):
                xn = x[2]
                if xn.wrapper:
                    break
                shadow |= locals_.get(xn.id, set())
                if xn.name:
                    target = xn
                    break
            if target is not None and word != target.name and word not in shadow:
                target.refs.add(word)
            # identifiers outside every node are module-level code: they are not anyone's reference
        # `var res = require('./response')`: the node holding it refers to that file's export (`<mod:lib/response>`)
        for rq in _REQUIRE.finditer(src):
            rel = rq.group(2) or rq.group(4)
            target_key = _mod_key(posixpath.normpath(posixpath.join(posixpath.dirname(path), rel)))
            holder = min((n for s0, e0, n in nodes if s0 <= rq.start() <= e0 and n.name and not n.wrapper),
                         key=lambda n: n.end - n.start, default=None)
            if holder is not None:
                holder.refs.add(target_key)
    return g


# =========================================================================== analysis

@dataclass
class FixResult:
    names: set[str] = field(default_factory=set)        # changed + everything that refers to them
    changed: list[str] = field(default_factory=list)    # node ids the fixes changed
    commits: list[str] = field(default_factory=list)
    complete: bool = False
    notes: list[str] = field(default_factory=list)
    # plan step 26.5: every package file the fixes changed, in the version the project uses (empty: not known for sure),
    # and what each module of that version imports (PyPI only)
    files: list[str] = field(default_factory=list)
    imports: dict[str, set[str]] = field(default_factory=dict)
    filters: set[str] = field(default_factory=set)      # Jinja: the fixes changed only these template filters


def _module(path: str, modules: list[str]) -> str | None:
    """src/jinja2/sandbox.py -> jinja2.sandbox (None: not a module of the package)."""
    parts = list(PurePosixPath(path).with_suffix("").parts)
    firsts = {m.split(".")[0] for m in modules}
    at = next((i for i, p in enumerate(parts) if p in firsts), None)
    if at is None:
        return None
    parts = parts[at:]
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _builds_own_names(tree: ast.AST, root: str) -> bool:
    """The module imports by a computed name that it may build itself from the package's own (`import_module("." + x,
    __package__)`, `f"{root}.plugins.{x}"`, pkgutil). A name handed in by a caller (`import_string(name)`) is not that: the
    caller writes it as a string, which is looked for in the package and in the project."""
    computed = own = False
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and (getattr(n.func, "attr", None) or getattr(n.func, "id", None)) in ("import_module", "__import__"):
            if not (n.args and isinstance(n.args[0], ast.Constant)):
                computed = True
                own = own or any(isinstance(x, ast.Name) and x.id == "__name__" or isinstance(x, ast.Constant) and isinstance(
                    x.value, str) and x.value.startswith(".") for a in n.args for x in ast.walk(a))
        elif isinstance(n, ast.Name) and n.id in ("__package__", "__path__") or isinstance(n, ast.Attribute) and n.attr in (
                "iter_modules", "walk_packages"):
            own = True
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(re.escape(root) + r"\.[\w.]*",
                                                                                                             n.value):
            own = True
    return computed and own


def import_graph(files: dict[str, str], modules: list[str]) -> dict[str, set[str]]:
    """module -> the package's own modules it may load. Every import counts wherever it stands (inside a function, under
    `if`), a package counts with its parents, and so does a module name written in a string (`import_module("x.y")`)."""
    mods = {m: (p, t) for p, t in files.items() if p.endswith(".py") and (m := _module(p, modules))}
    out: dict[str, set[str]] = {}
    for m, (path, text) in mods.items():
        got: set[str] = set()
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            out[m] = set(mods)              # cannot be read: it may load anything
            continue
        pkg = m.split(".") if path.endswith("__init__.py") else m.split(".")[:-1]
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                got |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                base = ".".join([*pkg[: len(pkg) - n.level + 1], *([n.module] if n.module else [])]) if n.level else n.module or ""
                got |= {base} | {f"{base}.{a.name}" for a in n.names}
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 120:
                v = n.value.strip(". :")
                got |= {x for x in mods if v == x or v.startswith((x + ".", x + ":")) or "." in x and v == x.split(".", 1)[1]}
        if _builds_own_names(tree, m.split(".")[0]):
            got |= set(mods)
        out[m] = {x for x in got if x in mods}
    return out


def loaded(imports: dict[str, set[str]], start: set[str]) -> set[str]:
    """Every module that importing `start` can load, parents included."""
    todo, seen = list(start), set()
    while todo:
        m = todo.pop()
        while m:
            if m in imports and m not in seen:
                seen.add(m)
                todo += imports[m]
            m = m.rpartition(".")[0]
    return seen


def _filters_only(g: Graph, start: list[str]) -> set[str]:
    """The Jinja filters (`do_xmlattr` -> xmlattr) when they are all that `start` can change: every changed name is a filter
    of filters.py, or a private helper there that only filters use. Otherwise empty."""
    out: set[str] = set()
    todo, seen = list(start), set()
    while todo:
        n = g.nodes[todo.pop()]
        if n.id in seen:
            continue
        seen.add(n.id)
        if PurePosixPath(n.file).name != "filters.py" or not n.name:
            return set()
        if n.name.startswith("do_"):
            out.add(n.name[3:])
        elif n.name.startswith("_"):
            users = [r for r in g.nodes.values() if n.name in r.refs and r is not n]
            if not users:
                return set()
            todo += [r.id for r in users]
        else:
            return set()
    return out


def _in_package(path: str, ecosystem: str, modules: list[str]) -> bool:
    if TEST_PATH.search(path) or NOT_SOURCE.search(path):
        return False
    if ecosystem == "npm":
        return path.endswith(JS_EXT) and not JS_SKIP.search(path)
    if not path.endswith(".py"):
        return False
    parts = PurePosixPath(path).parts
    for mod in modules:
        first = mod.split(".")[0]
        if first in parts[:-1] or PurePosixPath(path).stem == first:
            return True
    return False


def _source(path: str, ecosystem: str) -> bool:
    """A file the package is built from (code in any language), as opposed to tests, docs and metadata."""
    return not (TEST_PATH.search(path) or NOT_SOURCE.search(path) or JS_SKIP.search(path))


def _graph(repo: Path, rev: str, ecosystem: str, modules: list[str], package: str,
           memo: dict) -> tuple[Graph | None, str | None]:
    key = (str(repo), rev)
    if key in memo:
        return memo[key]
    paths = [p for p in _tree_files(repo, rev) if _in_package(p, ecosystem, modules)
             or ecosystem == "npm" and p == "package.json"]
    files = _read_many(repo, rev, paths)
    if sum(len(s) for s in files.values()) > MAX_SOURCE_BYTES:
        memo[key] = (None, f"package source too large to walk ({len(files)} files)")
        return memo[key]
    g = py_graph(files) if ecosystem != "npm" else js_graph(files, package)
    memo[key] = (g, None)
    return memo[key]


def analyze(advisories: list[dict], package: str, ecosystem: str, modules: list[str],
            root: Path | None = None, memo: dict | None = None, version: str | None = None,
            version_files=None) -> FixResult:
    """Names reached from what the fix commits of these advisories (one alias group) changed.

    The changed functions come from the fix commits; the walk back to the public API runs on the code of the version
    the project uses (`version`, downloaded from the registry), because callers change between versions (requests
    2.25 calls `extract_zipped_paths` from every HTTPS request; the release the fix was made on no longer does).
    Without that code the walk runs on the fix's parent and the result can prove `reachable`, never "not affected"."""
    res = FixResult()
    memo = memo if memo is not None else {}
    commits = fix_commits(advisories)
    if not commits:
        res.notes.append("no fix commit linked")
        return res
    if len(commits) > MAX_COMMITS:
        res.notes.append(f"{len(commits)} fix commits linked; only the first {MAX_COMMITS} were read")
        commits = commits[:MAX_COMMITS]
    complete = True
    by_repo: dict[str, list[str]] = {}
    for r, s in commits:
        by_repo.setdefault(r, []).append(s)
    any_package_change = False
    files_known, touched = len(commits) == len(fix_commits(advisories)), set()
    parent_graphs: list[tuple[Graph, list[str]]] = []
    for repo_name, shas in by_repo.items():
        repo, have, err = fetch(repo_name, shas, root)
        if err or repo is None:
            res.notes.append(f"{repo_name}: {err or 'fetch failed'}")
        for sha in shas:
            if sha not in have:
                complete = files_known = False
                res.notes.append(f"{repo_name}@{sha[:10]}: not fetched")
                continue
            res.commits.append(f"{repo_name}@{sha[:10]}")
            changed = _changed_lines(repo, sha)
            pkg_files = [p for p in changed if _in_package(p, ecosystem, modules)]
            other_src = [p for p in changed if p not in pkg_files and _source(p, ecosystem)]
            if not pkg_files:
                complete = files_known = False
                res.notes.append(f"{repo_name}@{sha[:10]}: changes no {ecosystem} source of {package}"
                                 + (f" ({', '.join(other_src[:3])})" if other_src else ""))
                continue
            any_package_change = True
            if other_src:
                complete = files_known = False
                res.notes.append(f"{repo_name}@{sha[:10]}: also changes {', '.join(other_src[:3])} (not walked)")
            old_g, why = _graph(repo, f"{sha}^", ecosystem, modules, package, memo)
            new_g, why2 = _graph(repo, sha, ecosystem, modules, package, memo)
            if old_g is None or new_g is None:
                complete = files_known = False
                res.notes.append(f"{repo_name}@{sha[:10]}: {why or why2}")
                continue
            parsed_tails = {"/".join(PurePosixPath(p).parts[-2:]) for p in pkg_files
                            if p not in old_g.unparsed and p not in new_g.unparsed}
            for p in pkg_files:
                if p in old_g.unparsed or p in new_g.unparsed:
                    if "/".join(PurePosixPath(p).parts[-2:]) in parsed_tails:
                        continue      # an old-Python copy (PyYAML's lib/ next to lib3/): the parsed copy counts
                    complete = False
                    res.notes.append(f"{p}: does not parse")
                    continue
                fc = changed[p]
                if p in old_g.by_file or p in old_g.lines:       # a file the fix added is not in the vulnerable version
                    touched.add(p)
                old_names = {n.name for n in old_g.by_file.get(p, []) if n.name}
                # a line that only lost or gained a trailing `,` / `;` at the same place (`a = 1;` -> `a = 1,` when a
                # declarator is added after it) is no change; compared in place, never against the whole file
                same = [(o, n) for o, n in fc.pairs if _norm_line(old_g.text(p, o)) == _norm_line(new_g.text(p, n))]
                old_lines = fc.old - {o for o, _ in same}
                new_lines = fc.new - {n for _, n in same}
                inserts = fc.inserts
                for at in inserts:            # inserted inside a function: that function changed
                    a1, a2 = old_g.innermost(p, at), old_g.innermost(p, at + 1)
                    if a1 is not None and a1 is a2 and a1.name:
                        res.changed.append(a1.id)
                for g, lines in ((old_g, old_lines), (new_g, new_lines)):
                    for ln in sorted(lines):
                        text = g.text(p, ln)
                        if not text or re.match(r"^(#|//|/?\*)", text):
                            continue          # blank or comment (JS comments are already blank once masked)
                        n = g.innermost(p, ln)
                        if n is None or n.name is None:
                            if not re.match(r"^(import\b|from\b.*\bimport\b|[})\];,]+$|['\"]use strict['\"];?$)", text):
                                complete = False
                                res.notes.append(f"{p}:{ln}: code outside any named function or assignment changed")
                            continue
                        if g is old_g:
                            res.changed.append(n.id)
                        elif n.name in old_names:      # same function on the fixed side
                            res.changed += [x.id for x in old_g.by_file.get(p, []) if x.name == n.name]
                        # a function the fix added did not exist in the vulnerable version: its callers changed
            parent_graphs.append((old_g, [c for c in res.changed if c in old_g.nodes]))
    res.changed = sorted(set(res.changed))
    if not res.changed:
        complete = False
        if any_package_change:
            res.notes.append("the fixes change no named function, class or statement")
        res.complete = False
        return res
    vg = None
    if version:
        key = ("version", package, ecosystem, version)
        if key not in memo:
            try:
                files = version_files(package, ecosystem, version) if version_files else \
                    registry_source(package, ecosystem, version, modules)
            except Exception as exc:  # no network, no such release: fall back to the fix's parent
                files = None
                memo[key + ("why",)] = f"{type(exc).__name__}: {str(exc)[:100]}"
            memo[key + ("files",)] = files
            memo[key] = (py_graph(files) if ecosystem != "npm" else js_graph(files, package)) if files else None
        vg = memo[key]
    if vg is not None:
        start, missing = _map_changed(vg, res.changed)
        if missing:
            complete = False
            res.notes.append(f"not found in {package} {version}: {', '.join(missing[:5])} (renamed or moved)")
        reached, private_dead = _closure(vg, start)
        src = memo.get(key + ("files",)) or {}
        if ecosystem != "npm" and files_known and src:
            have_mods = {_module(p, modules): p for p in src}
            want = {_module(p, modules) for p in touched}
            if want and None not in want and want <= set(have_mods):
                if key + ("imports",) not in memo:
                    memo[key + ("imports",)] = import_graph(src, modules)
                res.imports, res.files = memo[key + ("imports",)], sorted(want)
                if modules == ["jinja2"]:       # a name the version does not have is judged by its users before the fix
                    parts = [_filters_only(vg, start)] + ([_filters_only(g, ids) for g, ids in parent_graphs] if missing else [])
                    res.filters = set().union(*parts) if all(parts) else set()
        res.names |= reached
        res.notes.append(f"walked the code of {package} {version}")
    else:
        complete = False
        res.notes.append(f"the code of {package} {version or '(no version)'} could not be read"
                         + (f" ({memo.get(('version', package, ecosystem, version, 'why'))})"
                            if memo.get(("version", package, ecosystem, version, "why")) else "")
                         + ": walked the fix's parent instead (proves reachable, never 'not affected')")
        private_dead = set()
        for g, start in parent_graphs:
            reached, dead = _closure(g, start)
            res.names |= reached
            private_dead |= dead
    if private_dead:
        complete = False
        res.notes.append("changed private function(s) nobody refers to by name: "
                         + ", ".join(sorted(private_dead)[:5]) + " (maybe called through a registry)")
    res.complete = complete and bool(res.names)
    return res


def _qual(node_id: str) -> tuple[str, str]:
    """(file name, qualified name without position) of a node id `path:Qual.name@123`."""
    path, _, q = node_id.partition(":")
    return PurePosixPath(path).name, q.split("@", 1)[0]


def _map_changed(g: Graph, changed: list[str]) -> tuple[list[str], list[str]]:
    """The version's nodes for each changed node: same file name and qualified name, else the same qualified name
    anywhere (a moved file, a built `dist/` copy), else nothing (reported as missing)."""
    by_fq: dict[tuple[str, str], list[str]] = {}
    by_q: dict[str, list[str]] = {}
    for nid in g.nodes:
        f, q = _qual(nid)
        if g.nodes[nid].name:
            by_fq.setdefault((f, q), []).append(nid)
            by_q.setdefault(q, []).append(nid)
    start, missing = [], []
    for c in changed:
        f, q = _qual(c)
        hit = by_fq.get((f, q)) or by_q.get(q)
        if hit:
            start += hit
        else:
            missing.append(q)
    return start, missing


def registry_source(package: str, ecosystem: str, version: str, modules: list[str]) -> dict[str, str] | None:
    """The package's source files at `version`, from the public registry (a PyPI wheel or sdist, the npm tarball),
    cached on disk. Only the package name and version are sent."""
    import io
    import tarfile
    import zipfile

    import httpx
    store = cache_dir().parent / "packages"
    store.mkdir(parents=True, exist_ok=True)
    if ecosystem == "npm":
        meta = httpx.get(sources.npm_meta(package, version), timeout=30).raise_for_status().json()
        url = meta["dist"]["tarball"]
    else:
        meta = httpx.get(sources.pypi_json(package, version), timeout=30).raise_for_status().json()
        files = meta.get("urls", [])
        wheels = [f for f in files if f["filename"].endswith(".whl")]
        pure3 = [f for f in wheels if re.search(r"-py3[^-]*-none-any\.whl$|-py2\.py3-none-any\.whl$", f["filename"])]
        sdists = [f for f in files if f.get("packagetype") == "sdist"]
        cp3 = sorted((f for f in wheels if re.search(r"-cp3\d+-", f["filename"])), key=lambda f: f["filename"])
        # a Python 2 build (PyYAML 5.3.1 ships cp27 wheels first) would not parse: a py3 wheel (small), then the sdist
        pick = (pure3 or cp3 or sdists or wheels or [None])[0]
        if pick is None:
            return None
        url = pick["url"]
    name = re.sub(r"[^\w.-]", "_", f"{ecosystem}-{package}-{version}-{url.rsplit('/', 1)[-1]}")
    local = store / name
    if not local.exists():
        r = httpx.get(url, timeout=120, follow_redirects=True)
        r.raise_for_status()
        if len(r.content) > 80_000_000:
            return None
        local.write_bytes(r.content)
    data = local.read_bytes()
    out: dict[str, str] = {}
    want = (lambda p: p == "package/package.json" or p.endswith(JS_EXT)
            and not re.search(r"(^|/)node_modules/|\.min\.js$|\.d\.ts$", p)
            and not TEST_PATH.search(p)) if ecosystem == "npm" else \
        (lambda p: _in_package(p, "pypi", modules))
    total = 0
    if url.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if want(info.filename) and total < MAX_SOURCE_BYTES:
                    out[info.filename] = z.read(info).decode("utf-8", errors="replace")
                    total += len(out[info.filename])
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
            for m in t.getmembers():
                if m.isfile() and want(m.name) and total < MAX_SOURCE_BYTES:
                    f = t.extractfile(m)
                    if f:
                        out[m.name] = f.read().decode("utf-8", errors="replace")
                        total += len(out[m.name])
    if total >= MAX_SOURCE_BYTES:
        return None
    return out or None


def _norm_line(t: str) -> str:
    """A line without its trailing `,` / `;`: `a = 1;` -> `a = 1,` (a declarator added after it) is no change."""
    return t.strip().rstrip(",;").rstrip()


def _passes(n: Node, name: str, param: str, index: int | None, defined: set[str]) -> bool:
    """True when every use of `name` in `n` is a call that gives `param` a value that is certainly not None."""
    if name in n.uncalled or name not in n.calls:
        return False

    def sure(v) -> bool:
        return v is True or (isinstance(v, str) and v in defined)

    for pos, kws, star in n.calls[name]:
        if star:
            return False
        if not any(k == param and sure(v) for k, v in kws) and not (
                index is not None and index < len(pos) and sure(pos[index])):
            return False
    return True


def _method_only(r: Node, n: Node, methods: dict[str, set[str]]) -> bool:
    """`r` uses `n`'s name only as `Cls.name` of package classes that define a method of that name, and `n` is a
    module-level function: those uses are the methods, not `n`. Never true for JS nodes (no `attr_bases`)."""
    if n.cls is not None or n.name in r.bare or n.name not in r.attr_bases:
        return False
    return all(n.name in methods.get(b, ()) for b in r.attr_bases[n.name])


def _closure(g: Graph, start: list[str]) -> tuple[set[str], set[str]]:
    """Every name that reaches a changed node. A function that reaches it only through its `if P is None:` fallback
    is reached only by callers that leave P out (PyYAML: `safe_load` passes a Loader to `load`, so `load`'s
    FullLoader fallback does not make `safe_load` vulnerable; a project calling `load(text)` still is)."""
    referrers: dict[str, list[Node]] = {}
    in_file: dict[tuple[str, str], list[Node]] = {}
    for n in g.nodes.values():
        for r in n.refs:
            referrers.setdefault(r, []).append(n)
            in_file.setdefault((n.file, r), []).append(n)
    own: dict[str, set[str]] = {}
    bases: dict[str, set[str]] = {}
    for m in g.nodes.values():
        if m.cls and m.cls in g.nodes and g.nodes[m.cls].name and m.name:
            own.setdefault(g.nodes[m.cls].name, set()).add(m.name)
        if m.bases and m.name:
            bases.setdefault(m.name, set()).update(m.bases)
    # names of classes and functions the package defines: an argument naming one is certainly not None
    defined = g.py_defs - g.py_assigned
    methods: dict[str, set[str]] = {}
    for cname in set(own) | set(bases):      # a class's methods include the ones it inherits from package classes
        todo, seen_c, acc = [cname], set(), set()
        while todo:
            x = todo.pop()
            if x in seen_c:
                continue
            seen_c.add(x)
            acc |= own.get(x, set())
            todo.extend(bases.get(x, ()))
        methods[cname] = acc
    # cond[node id]: None = reached whatever the caller passes; (param, index) = only when the caller leaves it out
    cond: dict[str, tuple[str, int | None] | None] = {}
    names: set[str] = set()
    queue: list[tuple[str, tuple[str, int | None] | None]] = [(s, None) for s in start]
    private_dead = {g.nodes[s].name for s in start if g.nodes[s].name and g.nodes[s].name.startswith("_")
                    and not g.nodes[s].name.startswith("__") and g.nodes[s].cls is None
                    and not referrers.get(g.nodes[s].name)}
    while queue:
        nid, c = queue.pop()
        if nid in cond and (cond[nid] is None or cond[nid] == c):
            continue
        if nid in cond:
            c = None          # reached under two different conditions: count it as reached in every case
        cond[nid] = c
        n = g.nodes[nid]
        if n.cls:
            queue.append((n.cls, None))
        if not n.name:
            continue
        if n.cls and n.name.startswith("__") and n.name.endswith("__"):
            continue          # `__init__` reaches its class only; every class has one
        names.add(n.name)
        for r in (in_file.get((n.file, n.name), []) if n.private else referrers.get(n.name, [])):
            if c is not None and _passes(r, n.name, *c, defined):
                continue      # this caller always gives the parameter: the fallback path is not taken
            if r is n and n.plain is not None and n.name not in n.plain and all(
                    n.name in methods.get(b, ()) for b in n.attr_bases.get(n.name, ())):
                continue      # `x.Loader.name(...)` inside `name` is another object's method, not a recursive call
                              # (`mod.name(...)` with a module name is kept: it may be the function itself)
            if _method_only(r, n, methods):
                continue      # `Cls.name(...)` is the class's own method, not this module function
            queue.append((r.id, r.fallback.get(n.name)))
    return names, private_dead
