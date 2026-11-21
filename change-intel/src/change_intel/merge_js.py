"""Merge check for JavaScript / TypeScript (plan step 3.1): route-control gaps and signature changes.

No JS parser is bundled; a small scanner masks comments, strings, template literals and regex literals (same
length, so offsets and line numbers stay right) and the checks read the masked text.

Routes understood (methods are kept, `all` / unknown = any method, like the Python check):
- call style: `app.get("/x", mw1, [mw2], handler)` on any app / router object: Express, Hono, Koa-router, and
  Fastify's `fastify.get("/x", { preHandler: [auth] }, handler)` (hook names inside the options object count);
  a route must have a handler after the path, so `axios.get("/x", { params })` or `map.get("k")` is not one;
- NestJS: a controller method decorated `@Get()` / `@Post(":id")` ...; its other decorators (`@UseGuards(A)` is
  read as `UseGuards(A)`, `@Roles("admin")` as `Roles`) are its controls; class decorators apply to every method;
- Next.js route handlers: `app/**/route.ts` exports `GET` / `POST` ... and `pages/api/**` default exports. The
  controls are the wrappers (`export const GET = withAuth(...)`, `export default withAuth(handler)`) and the
  security-named calls in the handler body (`await auth()`, `getServerSession(...)`).

A middleware mounted with `router.use(mw)` before a route protects it, so a new route after such a line is not a gap.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "all"}
NEXT_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
NEST_ROUTE = {"Get", "Post", "Put", "Delete", "Patch", "Head", "Options", "All"}
# objects whose .get / .post are HTTP clients or containers, never route definitions
CLIENTS = {"axios", "http", "https", "fetch", "request", "client", "agent", "supertest", "cy", "ky", "got",
           "superagent", "instance", "httpClient", "$http", "res", "req", "ctx", "c", "headers", "params", "query",
           "searchParams", "cache", "map", "store", "session", "cookies", "url", "form", "formData", "storage"}
# middleware that parses or serves, not a control
NOT_CONTROLS = re.compile(r"^(express\.(json|urlencoded|text|raw|static)|bodyParser(\..*)?|json|urlencoded|"
                          r"upload(\..*)?|multer(\..*)?|compression|cookieParser|morgan|logger|asyncHandler|"
                          r"catchAsync|wrap|nocache|Api\w*|HttpCode|Header|Redirect|Render|Version|SetMetadata|"
                          r"UsePipes|UseInterceptors|UseFilters|SerializeOptions|Body|Param|Query|Req|Res|"
                          r"with(Axiom|Sentry|Logging|Logger|Tracing|Metrics|Errors?|ErrorHandler))$")
FASTIFY_HOOKS = re.compile(r"\b(preHandler|onRequest|preValidation|preParsing)\s*:")
IDENT = r"[A-Za-z_$][\w$]*"
_CHAIN = re.compile(rf"^\s*(?:await\s+)?({IDENT}(?:\s*\.\s*{IDENT})*)\s*(\(|$)")


# =========================================================================== scanner

def mask(src: str) -> tuple[str, dict[int, str]]:
    """Comments -> spaces; string / template / regex contents -> spaces (the quotes stay). Returns the masked text
    and {offset of the opening quote: literal value} for plain strings and templates without `${`."""
    out = list(src)
    lits: dict[int, str] = {}
    i, n = 0, len(src)
    prev = ""   # last significant character, to tell a regex from a division

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if ch in "\"'`":
            j = i + 1
            interp = False
            while j < n and src[j] != ch:
                if src[j] == "\\":
                    j += 2
                    continue
                if ch != "`" and src[j] == "\n":
                    break
                if ch == "`" and src[j] == "$" and j + 1 < n and src[j + 1] == "{":
                    interp = True
                j += 1
            if not interp:
                lits[i] = src[i + 1:j]
            blank(i + 1, min(j, n))
            i = j + 1
            prev = ch
            continue
        if ch == "/" and (prev == "" or prev in "(,=:[!&|?{};+-*%<>~^" or src[max(0, i - 7):i].rstrip().endswith(
                ("return", "typeof", "case"))):
            j = i + 1
            cls = False
            while j < n and src[j] != "\n":
                c = src[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "[":
                    cls = True
                elif c == "]":
                    cls = False
                elif c == "/" and not cls:
                    break
                j += 1
            if j < n and src[j] == "/":
                blank(i + 1, j)
                i = j + 1
                prev = "/"
                continue
        if not ch.isspace():
            prev = ch
        i += 1
    return "".join(out), lits


def _close(m: str, i: int) -> int:
    """Index of the bracket that closes the one at m[i] (or len(m))."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    for j in range(i, len(m)):
        c = m[j]
        if c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return j
    return len(m)


def split_args(m: str, start: int, end: int, angle: bool = False) -> list[tuple[int, int]]:
    """Top-level comma-separated spans of m[start:end]. `angle`: also nest in TypeScript generics
    (`Record<string, string>` is one parameter); the `>` of `=>` closes nothing."""
    spans, depth, a = [], 0, start
    for j in range(start, end):
        c = m[j]
        if c in "([{" or angle and c == "<":
            depth += 1
        elif c in ")]}" or angle and c == ">" and m[j - 1:j] != "=":
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((a, j))
            a = j + 1
    if m[a:end].strip():
        spans.append((a, end))
    return [(s, e) for s, e in spans if m[s:e].strip()]


def _lineno(src: str, off: int) -> int:
    return src.count("\n", 0, off) + 1


def _name_of(text: str) -> str | None:
    """`requireAuth`, `auth.required`, `requireRole("x")` -> the dotted name; None for a function expression."""
    t = text.strip()
    if "=>" in t or t.startswith(("function", "async", "(", "{", "[")):
        return None
    mm = _CHAIN.match(t)
    return re.sub(r"\s+", "", mm.group(1)) if mm else None


def _controls_in(m: str, s: int, e: int, nested: int = 0) -> list[str]:
    """Control names in one middleware argument: a name, a call, an array of them, or a Fastify options object."""
    t = m[s:e].strip()
    off = s + (len(m[s:e]) - len(m[s:e].lstrip()))
    if t.startswith("["):
        close = _close(m, off)
        return [c for a, b in split_args(m, off + 1, close) for c in _controls_in(m, a, b, nested + 1)]
    if t.startswith("{"):
        out: list[str] = []
        close = _close(m, off)
        body = m[off:close]
        for h in FASTIFY_HOOKS.finditer(body):
            v = off + h.end()
            while v < close and m[v].isspace():
                v += 1
            if v < close and m[v] == "[":
                out += _controls_in(m, v, _close(m, v) + 1, nested + 1)
            else:
                spans = split_args(m, v, close)
                if spans:
                    out += _controls_in(m, spans[0][0], spans[0][1], nested + 1)
        return out
    nm = _name_of(t)
    return [nm] if nm and not _not_control(nm) else []


# =========================================================================== routes

@dataclass
class Route:
    key: str                       # identity across versions of the file
    methods: frozenset[str] | None  # None = any
    controls: list[str]            # on the route itself
    line: int
    offset: int = 0
    inherited: set[str] = field(default_factory=set)   # router.use(...) before it, class decorators

    @property
    def effective(self) -> set[str]:
        return set(self.controls) | self.inherited


def _call_routes(src: str, m: str, lits: dict[int, str]) -> list[Route]:
    out: list[Route] = []
    uses: list[tuple[int, str, str, list[str]]] = []   # (offset, object, path prefix, controls) of obj.use(...)
    for mm in re.finditer(rf"(?<![\w$.])({IDENT})\s*\.\s*(use|{'|'.join(sorted(VERBS))})\s*\(", m):
        obj, verb = mm.group(1), mm.group(2)
        # `api` / `adminApi` are often routers (`const api = express.Router()`): not skipped; a client call is
        # still rejected below (a literal path and a handler after it are required)
        if obj in CLIENTS or obj.lower().endswith(("client", "cache", "map", "store")):
            continue
        open_ = mm.end() - 1
        args = split_args(m, open_ + 1, _close(m, open_))
        if verb == "use":
            first = args[0][0] + (len(m[args[0][0]:args[0][1]]) - len(m[args[0][0]:args[0][1]].lstrip())) if args else -1
            prefix = lits.get(first, "") if first in lits else ""
            if args and m[args[0][0]:args[0][1]].strip().startswith(("'", '"', "`")) and first not in lits:
                continue          # a computed path: which routes it covers is unknown, so it protects none
            ctrls = [c for a, b in args for c in _controls_in(m, a, b)
                     if (a, b) != args[0] or not m[a:b].strip().startswith(("'", '"', "`"))]
            uses.append((mm.start(), obj, prefix, ctrls))
            continue
        if len(args) < 2:
            continue
        p0 = args[0][0] + (len(m[args[0][0]:args[0][1]]) - len(m[args[0][0]:args[0][1]].lstrip()))
        if p0 not in lits:
            continue          # the first argument must be a literal path
        last = m[args[-1][0]:args[-1][1]].strip()
        if last.startswith("{") or last.startswith("["):
            continue          # an options object last: a client call, not a route
        ctrls = [c for a, b in args[1:-1] for c in _controls_in(m, a, b)]
        meth = None if verb == "all" else frozenset({verb.upper()})
        out.append(Route(f"{obj}.{verb} {lits[p0]}", meth, ctrls, _lineno(src, mm.start()), mm.start()))
    for r in out:
        obj = r.key.split(".", 1)[0]
        path = r.key.split(" ", 1)[1] if " " in r.key else ""
        for off, o, prefix, ctrls in uses:
            # `router.use("/admin", requireAuth)` covers /admin and /admin/..., not /account
            covers = not prefix or prefix == "/" or path == prefix or path.startswith(prefix.rstrip("/") + "/")
            if o == obj and off < r.offset and covers:
                r.inherited |= set(ctrls)
    return out


_DECO = re.compile(rf"@({IDENT})\s*(\()?")


def _decorators_before(m: str, end: int) -> list[tuple[str, int, int]]:
    """The decorators that directly precede offset `end` (skipping modifiers), as (name, start, end-of-decorator)."""
    found = []
    pos = end
    while True:
        k = pos - 1
        while k >= 0 and m[k].isspace():
            k -= 1
        if k < 0:
            break
        if m[k] == ")":
            # find the matching "(" backwards
            depth, j = 0, k
            while j >= 0:
                if m[j] == ")":
                    depth += 1
                elif m[j] == "(":
                    depth -= 1
                    if depth == 0:
                        break
                j -= 1
            head = re.search(rf"@({IDENT})\s*$", m[:j])
            if not head:
                break
            found.append((head.group(1), head.start(), k + 1))
            pos = head.start()
            continue
        head = re.search(rf"@({IDENT})$", m[:k + 1])
        if not head:
            break
        found.append((head.group(1), head.start(), k + 1))
        pos = head.start()
    return list(reversed(found))


def _not_control(name: str) -> bool:
    """Parsers, loggers, error wrappers: matched on the full name or its last part (`utils.asyncHandler`)."""
    return bool(NOT_CONTROLS.match(name) or NOT_CONTROLS.match(name.rsplit(".", 1)[-1]))


def _deco_controls(m: str, decos: list[tuple[str, int, int]]) -> list[str]:
    out = []
    for name, s, e in decos:
        if name in NEST_ROUTE or name == "Controller" or _not_control(name):
            continue
        if name == "UseGuards" and m[e - 1] == ")":
            open_ = m.index("(", s)
            out += [f"{name}({c})" for a, b in split_args(m, open_ + 1, e - 1) for c in _controls_in(m, a, b)]
        else:
            out.append(name)
    return out


def _nest_routes(src: str, m: str, lits: dict[int, str]) -> list[Route]:
    if "@Controller" not in m:
        return []
    out: list[Route] = []
    classes = [(c.start(), _deco_controls(m, _decorators_before(m, c.start())))
               for c in re.finditer(r"\b(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+", m)]
    for meth in re.finditer(rf"^[ \t]*(?:(?:public|private|protected|static|async)\s+)*({IDENT})\s*\(", m, re.M):
        decos = _decorators_before(m, meth.start())
        verbs = [d for d in decos if d[0] in NEST_ROUTE]
        if not verbs:
            continue
        name, s, e = verbs[0]
        path_lit = next((v for o, v in lits.items() if s < o < e), "")
        meth_set = None if name == "All" else frozenset(d[0].upper() for d in verbs)
        r = Route(f"{name} {path_lit} {meth.group(1)}", meth_set, _deco_controls(m, decos),
                  _lineno(src, meth.start(1)), meth.start())
        cls = [c for c in classes if c[0] < meth.start()]
        if cls:
            r.inherited |= set(cls[-1][1])
        out.append(r)
    return out


def is_next_route(path: str) -> bool:
    p = "/" + path
    return (bool(re.search(r"/app/(.+/)?route\.(js|ts|jsx|tsx|mjs)$", p))
            or bool(re.search(r"/pages/api/.+\.(js|ts|jsx|tsx|mjs)$", p)))


_SEC_CALL = re.compile(
    r"(?<![\w$.])(?:await\s+)?((?:[A-Za-z_$][\w$]*\.)?[A-Za-z_$][\w$]*)\s*\(")


def _security_calls(m: str, s: int, e: int) -> list[str]:
    from .merge_check import SECURITY_WORDS
    out = []
    for c in _SEC_CALL.finditer(m, s, e):
        nm = c.group(1)
        last = nm.rsplit(".", 1)[-1]
        if SECURITY_WORDS.search(last) and last not in ("json", "status", "send") and nm not in out:
            out.append(nm)
    return out


def _next_routes(path: str, src: str, m: str) -> list[Route]:
    out: list[Route] = []
    if re.search(r"/pages/api/", "/" + path):
        d = re.search(r"\bexport\s+default\s+", m)
        if not d:
            return []
        rest_start = d.end()
        wrappers = []
        k = rest_start
        while True:
            w = re.match(rf"\s*({IDENT}(?:\.{IDENT})*)\s*\(", m[k:])
            if not w or w.group(1) in ("async", "function"):
                break
            wrappers.append(w.group(1))
            k += w.end()
        body_s, body_e = d.end(), len(m)
        target = re.match(rf"\s*({IDENT})\s*\)", m[k:]) if wrappers else re.match(rf"\s*({IDENT})\s*;?\s*$", m[k:k + 80])
        if target:   # `export default withAuth(handler)`: the body is the named function
            f = re.search(rf"(?:function\s+{re.escape(target.group(1))}\s*\(|(?:const|let)\s+{re.escape(target.group(1))}\s*=)", m)
            if f:
                b = m.find("{", f.end())
                body_s, body_e = b, _close(m, b) if b >= 0 else len(m)
        wrappers = [w for w in wrappers if not _not_control(w)]
        out.append(Route(f"{path} default", None, wrappers + _security_calls(m, body_s, body_e),
                         _lineno(src, d.start()), d.start()))
        return out
    for e in re.finditer(rf"\bexport\s+(?:async\s+)?(?:function\s+({IDENT})\s*\(|(?:const|let|var)\s+({IDENT})\s*=\s*)", m):
        verb = e.group(1) or e.group(2)
        if verb not in NEXT_VERBS:
            continue
        wrappers = []
        k = e.end()
        if e.group(2):
            while True:
                w = re.match(rf"\s*({IDENT}(?:\.{IDENT})*)\s*\(", m[k:])
                if not w or w.group(1) in ("async", "function"):
                    break
                wrappers.append(w.group(1))
                k += w.end()
        wrappers = [w for w in wrappers if not _not_control(w)]
        p = e.end() - 1 if e.group(1) else m.find("(", k)     # the parameter list (it may hold a `{ params }` pattern), then the body
        pc = _close(m, p) if p >= 0 else len(m)
        after = re.match(r"\s*(?::[^={]*)?(?:=>)?\s*", m[pc + 1:])
        b = pc + 1 + (after.end() if after else 0)
        if b < len(m) and m[b] == "{":
            body_s, body_e = b, _close(m, b)
        else:     # an expression body: up to the end of the statement
            semi = m.find(";", b)
            body_s, body_e = b, semi if semi >= 0 else len(m)
        out.append(Route(f"{path} {verb}", frozenset({verb}), wrappers + _security_calls(m, body_s, body_e),
                         _lineno(src, e.start()), e.start()))
    return out


def routes(path: str, src: str | None) -> dict[str, Route] | None:
    """key -> Route for one file; {} for no file or no routes."""
    if src is None:
        return {}
    m, lits = mask(src)
    rs = _next_routes(path, src, m) if is_next_route(path) else _call_routes(src, m, lits) + _nest_routes(src, m, lits)
    out: dict[str, Route] = {}
    for r in rs:
        k, i = r.key, 2
        while k in out:      # the same path registered twice: keep both, by order
            k, i = f"{r.key} #{i}", i + 1
        out[k] = r
    return out


def route_scope(path: str) -> str:
    """Where a rollout applies: the file's directory; for Next.js routes, the routes root (app/api, pages/api)."""
    if is_next_route(path):
        p = "/" + path
        mm = re.search(r"^(.*?/(?:app/api|pages/api|app))(?:/|$)", p)
        return mm.group(1).lstrip("/") if mm else str(PurePosixPath(path).parent)
    return str(PurePosixPath(path).parent)


def in_scope(path: str, scope: str) -> bool:
    if is_next_route(path):
        return ("/" + path).startswith("/" + scope.rstrip("/") + "/") or scope in (".", "")
    return str(PurePosixPath(path).parent) == scope


# =========================================================================== signatures

_FN = re.compile(rf"\bexport\s+(?:default\s+)?(?:async\s+)?function\s*\*?\s*({IDENT})\s*(?:<[^>()]*>)?\s*\("
                 rf"|\bexport\s+(?:const|let|var)\s+({IDENT})\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\s*\*?\s*{IDENT}?\s*)?(?:<[^>()]*>)?\s*\(")


def _param_info(m: str, open_: int) -> dict | None:
    close = _close(m, open_)
    after = m[close + 1:close + 40].lstrip()
    spans = split_args(m, open_ + 1, close, angle=True)
    req, total, rest = 0, 0, False
    for a, b in spans:
        t = m[a:b].strip()
        if re.match(r"this\s*:", t):
            continue
        if t.startswith("..."):
            rest = True
            continue
        total += 1
        depth, optional = 0, False
        for j, c in enumerate(t):
            if c in "([{<":
                depth += 1
            elif c in ")]}" or c == ">" and t[j - 1:j] != "=":
                depth -= 1
            elif depth == 0 and (c == "=" and t[j + 1:j + 2] != ">" or c == "?" and t[j + 1:j + 2] == ":"):
                optional = True
                break
        if not optional and req == total - 1:
            req += 1
    return {"required": req, "total": total, "rest": rest, "arrow_or_fn": after.startswith(("=>", "{", ":"))}


def signatures(src: str | None) -> dict[str, dict]:
    """Exported functions (and arrow consts): name -> {required, total, rest, line}."""
    if not src:
        return {}
    m, _ = mask(src)
    out = {}
    for f in _FN.finditer(m):
        nm = f.group(1) or f.group(2)
        info = _param_info(m, f.end() - 1)
        if info and info.pop("arrow_or_fn"):
            info["line"] = _lineno(src, f.start())
            out[nm] = info
    return out


def fits(sig: dict, n: int) -> bool:
    return sig["required"] <= n and (sig["rest"] or n <= sig["total"])


def calls(src: str, lines: set[int], names: set[str]) -> list[tuple[str, int, int | None]]:
    """(name, line, number of arguments or None when a spread hides it) for calls of `names` that start on `lines`;
    method calls (`x.name(`) and definitions are skipped."""
    if not names:
        return []
    m, _ = mask(src)
    pat = re.compile(rf"(?<![\w$.])(?:new\s+)?({'|'.join(re.escape(n) for n in names)})\s*(?:<[^>()]*>)?\s*\(")
    out = []
    for c in pat.finditer(m):
        line = _lineno(src, c.start(1))
        if line not in lines:
            continue
        before = m[max(0, c.start() - 20):c.start()]
        if re.search(r"(function\s*\*?|def|class)\s*$", before):
            continue
        open_ = c.end() - 1
        args = split_args(m, open_ + 1, _close(m, open_))
        n = None if any(m[a:b].strip().startswith("...") for a, b in args) else len(args)
        out.append((c.group(1), line, n))
    return out
