"""Proof from the code, without a model, that a change alters nothing but the form of a refusal (plan step 22.3).

A model rates an edit near a login check `medium` because of where it is. `/api/` -> `/apis/` in a login decorator was called
a medium authentication change, although an anonymous user is refused either way: with a redirect instead of a 401. Here the
old and the new version of every changed Python file are parsed and brought to one form, in which
  - a returned refusal is one symbol: a constant body with 401 / 403, or a redirect to a login page;
  - an `if` with a side-effect-free condition, whose two ways both end in that same refusal, is that refusal;
  - `if x: return a` + `else: b` is the same as `if x: return a` followed by `b`.
When both versions are then identical, everything else in the change is unchanged code and the model's own claim is withdrawn:
risk `low`, no area, no suggested test. What the deterministic rules found (floor, areas, tests) is the guard's and stays.
Anything not understood (another language, a new, deleted or renamed file, a syntax error, a missing file) proves nothing,
and the model's verdict stands. Models are not asked: their answers to "does the outcome differ" were measured and lost
real security fixes (see the plan's progress log, 22.3).
"""

from __future__ import annotations

import ast
import re
import warnings

from .change import Change

REFUSED = "<refused>"                    # not a legal identifier, so no source code can contain it
WEB = re.compile(r"^(?:flask|quart|django\.(?:shortcuts|http|urls)|werkzeug\.utils)$")
LOGIN_PATH = re.compile(r"^/(?:[\w-]+/)*(?:log-?in|sign-?in)/?$", re.IGNORECASE)
LOGIN_VIEW = re.compile(r"^(?:[\w-]+[.:])*(?:log_?in|sign_?in)$", re.IGNORECASE)
PURE_METHODS = {"startswith", "endswith", "lower", "upper", "strip"}


def _web_names(tree: ast.Module) -> dict[str, str]:
    """{local name: framework name} for names a web framework import binds and nothing else in the file does."""
    found: dict[str, str] = {}
    bound: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                name = a.asname or a.name.split(".")[0]
                bound.append(name)
                if isinstance(n, ast.ImportFrom) and not n.level and WEB.match(n.module or ""):
                    found[name] = a.name
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.append(n.name)
        elif isinstance(n, ast.arg):
            bound.append(n.arg)
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            bound.append(n.id)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            bound += n.names * 2
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
            bound.append(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            bound.append(n.rest)
    if "*" in bound:
        return {}
    return {k: v for k, v in found.items() if bound.count(k) == 1}


def _constant(e: ast.AST) -> bool:
    if isinstance(e, ast.Constant):
        return True
    if isinstance(e, (ast.List, ast.Tuple)):
        return all(_constant(x) for x in e.elts)
    return isinstance(e, ast.Dict) and all(k is not None and _constant(k) for k in e.keys) and all(map(_constant, e.values))


def _pure(e: ast.AST) -> bool:
    if isinstance(e, (ast.Constant, ast.Name)):
        return True
    if isinstance(e, ast.Attribute):
        return _pure(e.value)
    if isinstance(e, ast.UnaryOp):
        return _pure(e.operand)
    if isinstance(e, ast.BoolOp):
        return all(map(_pure, e.values))
    if isinstance(e, ast.Compare):
        return _pure(e.left) and all(map(_pure, e.comparators))
    if isinstance(e, (ast.Tuple, ast.List)):
        return all(map(_pure, e.elts))
    return (isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in PURE_METHODS and _pure(e.func.value)
            and not e.keywords and all(map(_pure, e.args)))


class _Normal(ast.NodeTransformer):
    def __init__(self, web: dict[str, str]):
        self.web = web

    def _call(self, e: ast.AST, *names: str) -> bool:
        return isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and self.web.get(e.func.id) in names

    def _refusal(self, e: ast.AST | None) -> bool:
        if isinstance(e, ast.Tuple) and len(e.elts) == 2 and isinstance(e.elts[1], ast.Constant) \
                and type(e.elts[1].value) is int and e.elts[1].value in (401, 403):
            body = e.elts[0]
            return _constant(body) or (self._call(body, "jsonify") and all(map(_constant, body.args))
                                       and all(k.arg and _constant(k.value) for k in body.keywords))
        if self._call(e, "HttpResponseForbidden"):
            return not e.keywords and all(map(_constant, e.args))
        if self._call(e, "redirect") and len(e.args) == 1 and not e.keywords:
            to = e.args[0]
            if isinstance(to, ast.Constant):
                return isinstance(to.value, str) and bool(LOGIN_PATH.match(to.value))
            return (self._call(to, "url_for", "reverse") and len(to.args) == 1 and not to.keywords
                    and isinstance(to.args[0], ast.Constant) and bool(LOGIN_VIEW.match(str(to.args[0].value))))
        return False

    def visit_Return(self, n: ast.Return) -> ast.AST:
        return ast.Return(ast.Name(REFUSED, ast.Load())) if self._refusal(n.value) else n

    def generic_visit(self, n: ast.AST) -> ast.AST:
        super().generic_visit(n)                      # inner blocks first
        for field in ("body", "orelse", "finalbody"):
            block = getattr(n, field, None)
            if isinstance(block, list):
                setattr(n, field, self._block(block))
        return n

    @staticmethod
    def _block(block: list) -> list:
        def refused(b: list) -> bool:
            return len(b) == 1 and isinstance(b[0], ast.Return) and isinstance(b[0].value, ast.Name) and b[0].value.id == REFUSED
        out: list = []
        for s in reversed(block):
            if isinstance(s, ast.If) and refused(s.body):
                out = [*s.orelse, *out]               # the body returns: the `else` part is simply what follows
                if not (_pure(s.test) and refused(out[:1])):
                    out.insert(0, ast.If(s.test, s.body, []))
            else:
                out.insert(0, s)
        return out


def _normal(text: str) -> str:
    tree = ast.parse(text)
    return ast.dump(_Normal(_web_names(tree)).visit(tree))


def same_refusals(old: str, new: str) -> bool:
    """Both Python files do the same, apart from the form in which a caller is refused."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")           # odd escapes in the project's own code
            return _normal(old) == _normal(new)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


def nothing_differs(change: Change) -> bool:
    """Every file of the change is a modified Python file with `same_refusals`."""
    if not change.files:
        return False
    for f in change.files:
        if f.status != "modified" or f.new_path != f.old_path or not f.new_path.endswith(".py") or "\nold mode " in "\n" + f.text:
            return False
        old, new = change.read_base(f.old_path), change.read_head(f.new_path)
        if old is None or new is None or not same_refusals(old, new):
            return False
    return True


def withdraw(verdict: dict) -> dict:
    """The verdict without the model's own claim; the guard adds what the rules found."""
    risk = "none" if verdict["risk_level"] == "none" else "low"
    return {**verdict, "risk_level": risk, "change_type": "security_neutral", "security_relevant": False, "categories": [],
            "suggested_tests": [], "explanation": "Compared old and new code: the logic is the same; at most the form in which "
            "a caller is refused changes (for example a login redirect instead of a 401)."}
