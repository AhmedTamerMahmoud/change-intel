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
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import merge_js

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
            r = _git(d, "fetch", "-q", "--depth=2", "--no-tags", f"https://github.com/{owner_repo}", *need,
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


def _changed_lines(repo: Path, sha: str) -> dict[str, tuple[set[int], set[int], set[int]]]:
    """path -> (old lines removed or changed, new lines added, old lines after which something was only inserted)."""
    r = _git(repo, "diff", "--unified=0", "--no-renames", "--no-color", f"{sha}^", sha)
    out: dict[str, tuple[set[int], set[int]]] = {}
    cur = None
    for ln in r.stdout.decode(errors="replace").splitlines():
        if ln.startswith("diff --git "):
            cur = None
        elif ln.startswith("+++ "):
            p = ln[4:].strip()
            cur = p[2:] if p.startswith("b/") else None
        elif ln.startswith("--- ") and cur is None:
            p = ln[4:].strip()
            if p.startswith("a/"):
                cur = p[2:]
        elif ln.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", ln)
            if not m:
                continue
            o, oc, n, nc = int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)
            old, new, ins = out.setdefault(cur, (set(), set(), set()))
            if oc:
                old.update(range(o, o + oc))
            else:
                ins.add(o)
            new.update(range(n, n + nc))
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


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    by_file: dict[str, list[Node]] = field(default_factory=dict)
    unparsed: list[str] = field(default_factory=list)
    lines: dict[str, list[str]] = field(default_factory=dict)     # masked source lines, for changes outside nodes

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
                        g.add(n)
                        visit(st.body, prefix + st.name + ".", nid)
                    else:
                        n.refs = _names_in(st, DEFS) - _py_locals(st)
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
                    if targets:
                        for t in targets:
                            g.add(Node(f"{path}:{t}@{st.lineno}", t, path, st.lineno, st.end_lineno or st.lineno,
                                       refs=refs - {t}))
                    else:
                        g.add(Node(f"{path}:<stmt>@{st.lineno}", None, path, st.lineno, st.end_lineno or st.lineno,
                                   refs=refs))

        top_defs = {st.name for st in tree.body if isinstance(st, DEFS)}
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


def js_graph(files: dict[str, str], package: str, g: Graph | None = None) -> Graph:
    """Functions, methods, classes and named assignments of JS / TS files, with the identifiers in each (nested
    function bodies belong to the nested node). `module.exports = function ...` / `export default` is named after
    the package, which is how a project that calls `require(pkg)(...)` refers to it."""
    g = g or Graph()
    for path, src in files.items():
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
                name = (package if a and a.group(1) is None else a.group(1)) if a else None
            spans.append((f.start(), merge_js._close(m, b), name, None))
            fn_spans.add(spans[-1][:2])
        for f in re.finditer(r"(?:module\.exports\s*=|export\s+default)\s*(?:async\s+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>", m):
            a = m.find("=>", f.start())
            rest = m[a + 2:]
            k = a + 2 + (len(rest) - len(rest.lstrip()))
            end = merge_js._close(m, k) if k < len(m) and m[k] == "{" else _stmt_end(m, k)
            spans.append((f.start(), end, package, None))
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
                    spans.append((a.start(), end, "module.exports" in m[a.start():rhs] and package or nm, None))
                    fn_spans.add(spans[-1][:2])
                continue      # a function expression: _JS_FUNC names it
            name = package if re.match(r"module\.exports\s*=", m[a.start():rhs]) else nm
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
        for s, e, n in nodes:
            n.cls = cls_ids.get(n.cls) if n.cls else None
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
    return g


# =========================================================================== analysis

@dataclass
class FixResult:
    names: set[str] = field(default_factory=set)        # changed + everything that refers to them
    changed: list[str] = field(default_factory=list)    # node ids the fixes changed
    commits: list[str] = field(default_factory=list)
    complete: bool = False
    notes: list[str] = field(default_factory=list)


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
    paths = [p for p in _tree_files(repo, rev) if _in_package(p, ecosystem, modules)]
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
    parent_graphs: list[tuple[Graph, list[str]]] = []
    for repo_name, shas in by_repo.items():
        repo, have, err = fetch(repo_name, shas, root)
        if err or repo is None:
            res.notes.append(f"{repo_name}: {err or 'fetch failed'}")
        for sha in shas:
            if sha not in have:
                complete = False
                res.notes.append(f"{repo_name}@{sha[:10]}: not fetched")
                continue
            res.commits.append(f"{repo_name}@{sha[:10]}")
            changed = _changed_lines(repo, sha)
            pkg_files = [p for p in changed if _in_package(p, ecosystem, modules)]
            other_src = [p for p in changed if p not in pkg_files and _source(p, ecosystem)]
            if not pkg_files:
                complete = False
                res.notes.append(f"{repo_name}@{sha[:10]}: changes no {ecosystem} source of {package}"
                                 + (f" ({', '.join(other_src[:3])})" if other_src else ""))
                continue
            any_package_change = True
            if other_src:
                complete = False
                res.notes.append(f"{repo_name}@{sha[:10]}: also changes {', '.join(other_src[:3])} (not walked)")
            old_g, why = _graph(repo, f"{sha}^", ecosystem, modules, package, memo)
            new_g, why2 = _graph(repo, sha, ecosystem, modules, package, memo)
            if old_g is None or new_g is None:
                complete = False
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
                old_lines, new_lines, inserts = changed[p]
                old_names = {n.name for n in old_g.by_file.get(p, []) if n.name}
                new_text = {_norm_line(t) for t in new_g.lines.get(p, [])}
                old_text = {_norm_line(t) for t in old_g.lines.get(p, [])}
                old_lines = {ln for ln in old_lines if _norm_line(old_g.text(p, ln)) not in new_text}
                new_lines = {ln for ln in new_lines if _norm_line(new_g.text(p, ln)) not in old_text}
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
            memo[key] = (py_graph(files) if ecosystem != "npm" else js_graph(files, package)) if files else None
        vg = memo[key]
    if vg is not None:
        start, missing = _map_changed(vg, res.changed)
        if missing:
            complete = False
            res.notes.append(f"not found in {package} {version}: {', '.join(missing[:5])} (renamed or moved)")
        reached, private_dead = _closure(vg, start)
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
        meta = httpx.get(f"https://registry.npmjs.org/{package}/{version}", timeout=30).raise_for_status().json()
        url = meta["dist"]["tarball"]
    else:
        meta = httpx.get(f"https://pypi.org/pypi/{package}/{version}/json", timeout=30).raise_for_status().json()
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
    want = (lambda p: p.endswith(JS_EXT) and not re.search(r"(^|/)node_modules/|\.min\.js$|\.d\.ts$", p)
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


def _closure(g: Graph, start: list[str]) -> tuple[set[str], set[str]]:
    referrers: dict[str, list[Node]] = {}
    for n in g.nodes.values():
        for r in n.refs:
            referrers.setdefault(r, []).append(n)
    seen: set[str] = set()
    names: set[str] = set()
    queue = list(start)
    private_dead = {g.nodes[s].name for s in start if g.nodes[s].name and g.nodes[s].name.startswith("_")
                    and not g.nodes[s].name.startswith("__") and g.nodes[s].cls is None
                    and not referrers.get(g.nodes[s].name)}
    while queue:
        nid = queue.pop()
        if nid in seen:
            continue
        seen.add(nid)
        n = g.nodes[nid]
        if n.cls:
            queue.append(n.cls)
        if not n.name:
            continue
        if n.cls and n.name.startswith("__") and n.name.endswith("__"):
            continue          # `__init__` reaches its class only; every class has one
        names.add(n.name)
        for r in referrers.get(n.name, []):
            if r.id not in seen:
                queue.append(r.id)
    return names, private_dead
