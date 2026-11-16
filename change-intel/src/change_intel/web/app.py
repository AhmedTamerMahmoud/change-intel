"""The web platform. Three pages: Changes (home, with the assess form), one Change, and Policy & accuracy.

    change-intel serve [--port 8000] [--models qwen3:8b,openrouter:qwen/qwen3-235b-a22b-2507]

Security (this is an AppSec product, so the platform holds itself to the same bar):
- binds to 127.0.0.1 by default; the JSON API can require a bearer token (CHANGE_INTEL_WEB_TOKEN);
- every form POST carries a CSRF token; responses send a strict CSP (no inline script) and no-sniff headers;
- user input reaches the engine only as diff *text* (no repository paths, no shell);
- only models on the server's allow-list can be chosen; diffs are capped at MAX_DIFF_BYTES;
- templates autoescape: diffs, titles and model text are untrusted data.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
import tomllib
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from ..change import Change
from ..config import CATEGORIES, PROJECT_DIR, RISKS, Settings, load_settings
from ..engine import assess_change
from ..policy import load_catalogue
from . import charts, views
from .store import Store

HERE = Path(__file__).parent
MAX_DIFF_BYTES = 2_000_000
DEMO_DIR = PROJECT_DIR / "demo" / "patches"
CASES_DIR = PROJECT_DIR / "benchmark" / "cases"
RESULTS_DIR = PROJECT_DIR / "benchmark" / "results"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
GROUPS = ("Demo app", "Planted risky changes", "Real CVE fixes", "Decoys (look risky, are safe)", "Ordinary commits")
KIND_GROUP = {"planted": GROUPS[1], "cve_fix": GROUPS[2], "decoy": GROUPS[3], "benign": GROUPS[4]}


def samples() -> list[dict]:
    """Changes to try: the demo app patches and the labelled benchmark cases (public open-source code)."""
    out = [{"id": f"demo:{p.stem}", "group": GROUPS[0], "project": "demo-notes", "path": p,
            "title": p.stem.split("-", 1)[-1].replace("-", " ").capitalize()} for p in sorted(DEMO_DIR.glob("*.patch"))]
    for d in sorted(CASES_DIR.glob("*/")):
        meta, patch = d / "case.toml", d / "change.patch"
        if not (meta.is_file() and patch.is_file()):
            continue
        try:
            m = tomllib.loads(meta.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            continue
        out.append({"id": f"case:{d.name}", "group": KIND_GROUP.get(m.get("kind", ""), GROUPS[4]), "path": patch,
                    "title": m.get("title") or d.name, "project": str(m.get("project", "")).split("/")[-1]})
    return sorted(out, key=lambda x: GROUPS.index(x["group"]))


def create_app(db_path: Path | None = None, settings: Settings | None = None, models: list[str] | None = None,
               token: str | None = None) -> FastAPI:
    s = settings or load_settings()
    store = Store(db_path or PROJECT_DIR / ".web" / "changes.db")
    allowed_models = ["none"] + [m for m in (models or []) if m and m != "none"]
    api_token = token if token is not None else os.environ.get("CHANGE_INTEL_WEB_TOKEN", "")
    csrf_key = secrets.token_bytes(32)
    sample_list = samples()
    sample_by_id = {x["id"]: x for x in sample_list}

    app = FastAPI(title="AppSec Change Intelligence", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    tpl = Jinja2Templates(directory=HERE / "templates")
    tpl.env.globals.update(RISKS=RISKS, CATEGORIES=CATEGORIES, DECISION_LABEL=views.DECISION_LABEL)
    tpl.env.filters["ago"] = _ago

    def csrf_token() -> str:
        ts = str(int(time.time()))
        return f"{ts}.{hmac.new(csrf_key, ts.encode(), hashlib.sha256).hexdigest()}"

    def check_csrf(tok: str) -> None:
        try:
            ts, sig = tok.split(".", 1)
            ok = hmac.compare_digest(sig, hmac.new(csrf_key, ts.encode(), hashlib.sha256).hexdigest())
            ok = ok and time.time() - int(ts) < 12 * 3600
        except (ValueError, AttributeError):
            ok = False
        if not ok:
            raise HTTPException(403, "invalid form token: reload the page and try again")

    def page(request: Request, name: str, active: str, status: int = 200, **ctx) -> HTMLResponse:
        ctx.update(active=active, csrf=csrf_token(), msg=request.query_params.get("msg", "")[:200])
        return tpl.TemplateResponse(request, name, ctx, status_code=status)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    def run(diff: str, title: str, project: str, source: str, description: str, model: str) -> int:
        if model not in allowed_models:
            raise HTTPException(400, f"model {model!r} is not enabled on this server")
        if not diff.strip():
            raise HTTPException(400, "the diff is empty")
        if len(diff.encode("utf-8", "replace")) > MAX_DIFF_BYTES:
            raise HTTPException(413, f"the diff is larger than {MAX_DIFF_BYTES // 1_000_000} MB")
        n = store.count() + 1
        change = Change.from_text(diff, f"web-{n}", (title + "\n\n" + description).strip())
        if not change.files:
            raise HTTPException(400, "no file changes found: paste a unified diff (git diff or a .patch file)")
        a, meta = assess_change(change, model, s)
        return store.add(title=title[:200] or f"Change {n}", project=project[:100], source=source,
                         description=description[:5000], diff=diff, assessment=a, meta=meta)

    # ------------------------------------------------------------------ 1. Changes (home)

    @app.get("/", response_class=HTMLResponse)
    def changes(request: Request, show: str = "all", q: str = "", risk: str = "", assess: int = 0, sample: str = ""):
        cv = views.changes_view(store.all(), load_catalogue(s.policy_file))
        rows = views.filter_rows(cv["rows"], show, risk, q)
        return page(request, "changes.html", "Changes", cv=cv, rows=rows, show=show, q=q, risk_f=risk if risk in RISKS else "",
                    open_form=bool(assess or sample or not cv["total"]), samples=sample_list,
                    sample=sample if sample in sample_by_id else sample_list[0]["id"] if sample_list else "",
                    models=allowed_models, max_mb=MAX_DIFF_BYTES // 1_000_000)

    @app.post("/assess")
    async def assess(mode: str = Form("sample"), diff: str = Form(""), sample: str = Form(""), title: str = Form(""),
                     project: str = Form(""), description: str = Form(""), model: str = Form("none"),
                     csrf: str = Form(""), upload: UploadFile | None = File(None)):
        check_csrf(csrf)
        source = mode
        if mode == "sample":
            x = sample_by_id.get(sample)
            if not x:
                raise HTTPException(400, "choose a sample change")
            diff = x["path"].read_text(encoding="utf-8", errors="replace")
            title, project, source = title or x["title"], project or x["project"], f"sample:{x['id']}"
        elif mode == "upload":
            if upload is None or not upload.filename:
                raise HTTPException(400, "choose a .patch or .diff file")
            diff = (await upload.read(MAX_DIFF_BYTES + 1)).decode("utf-8", "replace")
            title = title or Path(upload.filename).stem
        cid = run(diff, title, project, source, description, model)
        return RedirectResponse(f"/changes/{cid}", status_code=303)

    @app.post("/seed")
    def seed(csrf: str = Form("")):
        """Fill an empty platform: the engine assesses the demo patches and a spread of benchmark cases."""
        check_csrf(csrf)
        picks = [x for x in sample_list if x["group"] == GROUPS[0]]
        for g in GROUPS[1:]:
            picks += [x for x in sample_list if x["group"] == g][:6]
        for x in reversed(picks):
            run(x["path"].read_text(encoding="utf-8", errors="replace"), x["title"], x["project"],
                f"sample:{x['id']}", "", "none")
        return RedirectResponse(f"/?msg={quote(f'Assessed {len(picks)} sample changes')}", status_code=303)

    # ------------------------------------------------------------------ 2. One change

    def get_or_404(cid: int):
        rec = store.get(cid)
        if not rec:
            raise HTTPException(404, "change not found")
        return rec

    @app.get("/changes/{cid}", response_class=HTMLResponse)
    def change(request: Request, cid: int):
        return page(request, "change.html", "Changes", v=views.change_view(get_or_404(cid), load_catalogue(s.policy_file)))

    @app.get("/changes/{cid}/assessment.json")
    def change_json(cid: int):
        return JSONResponse(get_or_404(cid).assessment,
                            headers={"Content-Disposition": f'attachment; filename="assessment-{cid}.json"'})

    @app.post("/changes/{cid}/decision")
    def decide(cid: int, decision: str = Form(...), note: str = Form(""), csrf: str = Form("")):
        check_csrf(csrf)
        try:
            ok = store.decide(cid, decision, note)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not ok:
            raise HTTPException(409, "this change does not need a review decision")
        label = "Approved" if decision == "approved" else "Changes requested"
        return RedirectResponse(f"/changes/{cid}?msg={quote(label)}", status_code=303)

    # ------------------------------------------------------------------ 3. Policy & accuracy

    @app.get("/policy", response_class=HTMLResponse)
    def policy(request: Request, tab: str = "policy", cats: list[str] = Query(default=[]), risk: str = "high",
               flags: list[str] = Query(default=[]), run: str = ""):
        cat = load_catalogue(s.policy_file)
        ctx: dict = {"tab": "accuracy" if tab == "accuracy" else "policy"}
        if ctx["tab"] == "policy":
            ctx.update(sim=views.simulate(cat, cats or ["authorization"], risk, flags),
                       known_flags=sorted({f for t in cat.tests.values() for f in t.triggers}),
                       baseline=[cat.tests[b] for b in cat.baseline],
                       addable=sorted(cat.addable(), key=lambda t: t.id))
        else:
            av = views.accuracy_view(views.benchmark_runs(RESULTS_DIR), run or None)
            ctx.update(av=av, chart=Markup(charts.dumbbell(av["compare"])) if av and av["compare"] else "")
        return page(request, "policy.html", "Policy", **ctx)

    # old addresses
    @app.get("/changes")
    def old_changes(request: Request):
        return RedirectResponse("/" + (f"?{request.url.query}" if request.url.query else ""), status_code=301)

    @app.get("/benchmark")
    def old_benchmark():
        return RedirectResponse("/policy?tab=accuracy", status_code=301)

    # ------------------------------------------------------------------ JSON API (for CI)

    def check_token(request: Request) -> None:
        if api_token and not hmac.compare_digest(request.headers.get("authorization", ""), f"Bearer {api_token}"):
            raise HTTPException(401, "missing or wrong bearer token")

    @app.post("/api/assess")
    async def api_assess(request: Request):
        check_token(request)
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(400, "send JSON") from exc
        if not isinstance(body, dict) or not isinstance(body.get("diff"), str):
            raise HTTPException(400, 'send {"diff": "<unified diff>", "title": "...", "project": "..."}')
        cid = run(body["diff"], str(body.get("title", ""))[:200], str(body.get("project", ""))[:100], "api",
                  str(body.get("description", ""))[:5000], str(body.get("model", "none")))
        return {"id": cid, "url": f"/changes/{cid}", "assessment": store.get(cid).assessment}

    @app.get("/api/changes/{cid}")
    def api_change(request: Request, cid: int):
        check_token(request)
        rec = get_or_404(cid)
        return {"id": cid, "title": rec.title, "decision": rec.decision, "assessment": rec.assessment}

    @app.get("/healthz")
    def health():
        return {"ok": True, "changes": store.count(), "models": allowed_models}

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/") or request.url.path.endswith(".json"):
            return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
        return page(request, "error.html", "", status=exc.status_code, status_code=exc.status_code, detail=exc.detail)

    return app


def _ago(ts: float | None) -> str:
    if not ts:
        return ""
    d = max(0, time.time() - ts)
    if d < 90:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)} min ago"
    if d < 86400:
        return f"{int(d // 3600)} h ago"
    return f"{int(d // 86400)} d ago"


def serve(host: str = "127.0.0.1", port: int = 8000, models: list[str] | None = None, db: str | None = None) -> None:
    import uvicorn
    uvicorn.run(create_app(Path(db) if db else None, models=models), host=host, port=port, log_level="info")
