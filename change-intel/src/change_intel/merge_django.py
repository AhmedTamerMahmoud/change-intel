"""Django routes and the controls on them, for the merge check (plan step 26.4).

A Django route is a view that a `urls.py` names. Its controls can sit in four places: decorators on the view, mixins and
`@method_decorator` on a class-based view, `permission_classes` (Django REST), and a wrapper in urls.py
(`path("x/", login_required(views.x))`). `routes` puts them together per view, in the shape of merge_check.py_defs.

When the control of a view cannot be read (its base class is the project's own, or the view checks the user in its body,
or it opts out on purpose), the view is `opaque`: the merge check then says nothing about it."""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath

URL_CALLS = {"path", "re_path", "url"}
NAMES_URLS = re.compile(r"(^|/)(urls|urlconf|api_urls|routers?)(/[^/]+)?\.py$")
# decorators that restrict or tune a view without protecting it, or that switch a protection off
NOT_CONTROL = re.compile(
    r"^(require_(get|post|safe|http_methods)|api_view|action|never_cache|cache_\w+|vary_on_\w+|gzip_page|condition|etag|"
    r"last_modified|atomic|non_atomic_requests|csrf_exempt|ensure_csrf_cookie|xframe_options_(exempt|sameorigin)|"
    r"extend_schema\w*|swagger_auto_schema|renderer_classes|parser_classes|sensitive_\w+|register|receiver|"
    r"override_settings|sync_to_async|async_to_sync|\w*_exempt|register_\w+|allow_(?!any$)\w+)$")
OPT_OUT = {"login_not_required", "allow_any"}
STRONGER = re.compile(r"permission|staff|superuser|admin|user_passes_test|role|is_|scope|token", re.I)
LOGIN = {"login_required", "is_authenticated"}
BODY_CHECK = re.compile(r"\.is_authenticated|\.is_staff|\.is_superuser|has_(\w+_)?perms?\b|PermissionDenied|HttpResponseForbidden|check_\w*perm")
METHODS = {"require_get": {"GET"}, "require_post": {"POST"}, "require_safe": {"GET", "HEAD"}}
GENERIC = {                          # Django's and Django REST's own views: they hold no login check
    "View": None, "TemplateView": {"GET"}, "RedirectView": None, "ListView": {"GET"}, "DetailView": {"GET"},
    "ArchiveIndexView": {"GET"}, "YearArchiveView": {"GET"}, "MonthArchiveView": {"GET"}, "DayArchiveView": {"GET"},
    "FormView": {"GET", "POST"}, "CreateView": {"GET", "POST"}, "UpdateView": {"GET", "POST"}, "DeleteView": {"GET", "POST"},
    "APIView": None, "GenericAPIView": None, "ViewSet": None, "GenericViewSet": None, "ModelViewSet": None,
    "ReadOnlyModelViewSet": {"GET"}, "ListAPIView": {"GET"}, "RetrieveAPIView": {"GET"}, "CreateAPIView": {"POST"},
    "DestroyAPIView": {"DELETE"}, "UpdateAPIView": {"PUT", "PATCH"}, "ListCreateAPIView": {"GET", "POST"},
    "RetrieveUpdateAPIView": {"GET", "PUT", "PATCH"}, "RetrieveDestroyAPIView": {"GET", "DELETE"},
    "RetrieveUpdateDestroyAPIView": {"GET", "PUT", "PATCH", "DELETE"}}
# mixins that are not a control and hide none
PLAIN_MIXIN = {"SuccessMessageMixin", "ContextMixin", "SingleObjectMixin", "MultipleObjectMixin", "FormMixin",
               "TemplateResponseMixin", "ListModelMixin", "CreateModelMixin", "RetrieveModelMixin", "UpdateModelMixin",
               "DestroyModelMixin"}
AUTH_MIXIN = {"LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin", "AccessMixin"}
VERBS = {"get", "post", "put", "patch", "delete"}


def is_urls(path: str) -> bool:
    return bool(NAMES_URLS.search(path))


def _last(e: ast.expr) -> str:
    if isinstance(e, ast.Call):
        e = e.func
    return e.attr if isinstance(e, ast.Attribute) else e.id if isinstance(e, ast.Name) else ""


def control(name: str) -> str:
    """One name for one control, wherever it is written: LoginRequiredMixin, login_required -> login_required."""
    name = name.removesuffix("Mixin")
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _keep(names) -> list[str]:
    return sorted({c for n in names if n and (c := control(n)) and not NOT_CONTROL.match(c)})


def url_views(src: str | None) -> dict[str, list[str]]:
    """The views a urls.py names -> the wrappers around each one (`login_required(views.x)` -> x: [login_required])."""
    try:
        tree = ast.parse(src or "")
    except (SyntaxError, ValueError):
        return {}
    out: dict[str, list[str]] = {}

    def unwrap(e: ast.expr, wraps: list[str]) -> None:
        if isinstance(e, ast.Call):
            if isinstance(e.func, ast.Attribute) and e.func.attr == "as_view":
                name = _last(e.func.value)
            elif isinstance(e.func, ast.Call):                  # permission_required("x")(view)
                if e.args:
                    unwrap(e.args[0], [*wraps, _last(e.func)])
                return
            elif e.args and _last(e) not in ("include", "as_view"):
                return unwrap(e.args[0], [*wraps, _last(e)])
            else:
                return
        else:
            name = _last(e)
        if name:                    # routed twice: only what protects both ways counts
            c = _keep(wraps)
            out[name] = c if name not in out else [x for x in out[name] if x in c]

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        fn = _last(n)
        view = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg in ("view", "viewset")), None)
        if view is not None and (fn in URL_CALLS or fn == "register" and isinstance(n.func, ast.Attribute)):
            unwrap(view, [])
    return out


def _strings(e: ast.expr | None) -> set[str] | None:
    if isinstance(e, (ast.List, ast.Tuple, ast.Set)) and e.elts and all(isinstance(x, ast.Constant) and isinstance(x.value, str)
                                                                         for x in e.elts):
        return {x.value.upper() for x in e.elts}
    return None


def _permission_names(e: ast.expr | None) -> list[str]:
    return [_last(x) for x in e.elts] if isinstance(e, (ast.List, ast.Tuple)) else ["unreadable_permission"] if e is not None else []


def _decorators(decos: list[ast.expr]) -> tuple[list[str], set[str] | None]:
    names: list[str] = []
    methods: set[str] | None = None
    for d in decos:
        n = control(_last(d))
        args = d.args if isinstance(d, ast.Call) else []
        if n == "method_decorator" and args:
            inner = args[0].elts if isinstance(args[0], (ast.List, ast.Tuple)) else [args[0]]
            got, _ = _decorators(list(inner))
            names += got
        elif n == "permission_classes" and args:
            names += _permission_names(args[0])
        elif n in METHODS:
            methods = METHODS[n]
        elif n in ("require_http_methods", "api_view"):
            methods = _strings(args[0]) if args else {"GET"} if n == "api_view" else None
        else:
            names.append(_last(d))
    return names, methods


def routes(src: str | None, urls: dict[str, list[str]]) -> dict[str, dict]:
    """view name -> {decos (its controls), route, methods, line, opaque}, for the views of this file that `urls` names."""
    if not urls:
        return {}
    try:
        tree = ast.parse(src or "")
    except (SyntaxError, ValueError):
        return {}
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    out: dict[str, dict] = {}

    def of_class(n: ast.ClassDef, seen: tuple[str, ...] = ()) -> tuple[list[str], set[str] | None, bool]:
        names, methods = _decorators(n.decorator_list)
        opaque = False
        own = {x.name for x in n.body if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for b in n.bases:
            bn = _last(b)
            if bn in classes and bn not in seen and bn != n.name:
                bnames, bmethods, bopaque = of_class(classes[bn], (*seen, n.name))
                names, opaque = names + bnames, opaque or bopaque
                methods = bmethods if methods is None else methods
            elif bn in GENERIC:
                methods = GENERIC[bn] if methods is None else methods
            elif bn in AUTH_MIXIN or bn.endswith("Mixin") and STRONGER.search(bn) or control(bn) in LOGIN:
                names.append(bn)
            elif bn not in PLAIN_MIXIN:
                opaque = True
        for x in n.body:
            if isinstance(x, (ast.Assign, ast.AnnAssign)):
                target = x.targets[0] if isinstance(x, ast.Assign) else x.target
                if isinstance(target, ast.Name) and target.id == "permission_classes":
                    names += _permission_names(x.value)
            elif isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)) and x.name == "dispatch":
                names += _decorators(x.decorator_list)[0]
        if "get_permissions" in own:
            opaque = True
        verbs = {v.upper() for v in own & VERBS}
        return names, (verbs | (methods or set())) or None, opaque

    for n in tree.body:
        if getattr(n, "name", None) not in urls:
            continue
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names, methods = _decorators(n.decorator_list)
            opaque = False
        elif isinstance(n, ast.ClassDef):
            names, methods, opaque = of_class(n)
        else:
            continue
        decos = _keep([*names, *urls[n.name]])
        body = "\n".join(ast.unparse(x) for x in n.body)
        out[n.name] = {"kind": "function", "decos": decos, "route": True, "line": n.lineno,
                       "methods": frozenset(methods) if methods else None,
                       "opaque": opaque or bool(OPT_OUT & set(decos)) or bool(BODY_CHECK.search(body))}
    return out


def has(route: dict, wanted: str) -> bool:
    """The route carries the control, or one that includes it: a staff or permission check needs a login first."""
    if route.get("opaque") or wanted in route["decos"]:
        return True
    return wanted in LOGIN and any(d in LOGIN or STRONGER.search(d) for d in route["decos"])


def nearest(view_file: str, urls: dict[str, dict[str, list[str]]]) -> dict[str, list[str]]:
    """The url table for one view file: its own app's urls.py (same folder or a parent) before any other."""
    here = PurePosixPath(view_file).parent
    out: dict[str, list[str]] = {}
    for path in sorted(urls, key=lambda p: len(PurePosixPath(p).parent.parts)):
        up = PurePosixPath(path).parent
        if up == here or up in here.parents or here in up.parents:
            out.update(urls[path])          # the closest folder is last and wins
    return out
