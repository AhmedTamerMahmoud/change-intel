"""The web platform: assess changes, review them, see the test policy and the benchmark.

    change-intel serve [--port 8000] [--models qwen3:8b,openrouter:qwen/qwen3-235b-a22b-2507]

Security notes (this is an AppSec product, so the platform holds itself to the same bar):
- binds to 127.0.0.1 by default; the API can require a bearer token (CHANGE_INTEL_WEB_TOKEN);
- every form POST carries a CSRF token; responses send a strict CSP (no inline script) and no-sniff headers;
- user input is only ever handed to the engine as diff *text* (no repository paths, no shell);
- only models from the configured allow-list can be chosen; diffs are capped at MAX_DIFF_BYTES;
- all templates autoescape; diff, titles and model text are untrusted data.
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


def samples() -> list[dict]:
    """Changes users can try: the demo patches and the labelled benchmark cases (public open-source code)."""
    out = []
    for p in sorted(DEMO_DIR.glob("*.patch")):
        out.append({"id": f"demo:{p.stem}", "group": "Demo app", "title": p.stem.split("-", 1)[-1].replace("-", " ").capitalize(),
                    "project": "demo-notes", "path": p})
    kinds = {"cve_fix": "Real CVE fix commits", "planted": "Planted risky changes", "benign": "Ordinary commits",
             "decoy": "Decoys (look risky, are safe)"}
    for d in sorted(CASES_DIR.glob("*/")):
        meta, patch = d / "case.toml", d / "change.patch"
        if not (meta.is_file() and patch.is_file()):
            continue
        try:
            m = tomllib.loads(meta.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            continue
        out.append({"id": f"case:{d.name}", "group": kinds.get(m.get("kind", ""), "Other"), "kind": m.get("kind", ""),
                    "title": m.get("title") or d.name, "project": str(m.get("project", "")).split("/")[-1], "path": patch})
    order = {"Demo app": 0, "Planted risky changes": 1, "Real CVE fix commits": 2, "Decoys (look risky, are safe)": 3,
             "Ordinary commits": 4}
    return sorted(out, key=lambda x: order.get(x["group"], 9))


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
    tpl.env.filters["reason"] = views.top_reason
    tpl.env.filters["pct"] = lambda v: f"{100 * v:.1f}" if isinstance(v, (int, float)) else "–"

    def catalogue():
        return load_catalogue(s.policy_file)

    def mins():
        return views.test_minutes(s.policy_file)

    def csrf_token() -> str:
        ts = str(int(time.time()))
        sig = hmac.new(csrf_key, ts.encode(), hashlib.sha256).hexdigest()
        return f"{ts}.{sig}"

    def check_csrf(tok: str) -> None:
        try:
            ts, sig = tok.split(".", 1)
            ok = hmac.compare_digest(sig, hmac.new(csrf_key, ts.encode(), hashlib.sha256).hexdigest())
            fresh = time.time() - int(ts) < 12 * 3600
        except (ValueError, AttributeError):
            ok = fresh = False
        if not (ok and fresh):
            raise HTTPException(403, "invalid form token: reload the page and try again")

    def page(request: Request, name: str, active: str, **ctx) -> HTMLResponse:
        ctx.update(request=request, active=active, csrf=csrf_token(), msg=request.query_params.get("msg", "")[:200],
                   models=allowed_models, pending_n=sum(1 for r in store.all() if r.decision == "pending"))
        return tpl.TemplateResponse(request, name, ctx)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    def run(diff: str, title: str, project: str, source: str, description: str, model: str,
            created: float | None = None) -> int:
        if model not in allowed_models:
            raise HTTPException(400, f"model {model!r} is not enabled on this server")
        if not diff.strip():
            raise HTTPException(400, "the diff is empty")
        if len(diff.encode("utf-8", "replace")) > MAX_DIFF_BYTES:
            raise HTTPException(413, f"diff larger than {MAX_DIFF_BYTES // 1_000_000} MB")
        n = store.count() + 1
        change = Change.from_text(diff, f"web-{n}", (title + "\n\n" + description).strip())
        if not change.files:
            raise HTTPException(400, "no file changes found: paste a unified diff (git diff / .patch)")
        a, meta = assess_change(change, model, s)
        return store.add(title=title[:200] or f"Change {n}", project=project[:100], source=source,
                         description=description[:5000], diff=diff, assessment=a, meta=meta, created=created)

    # ------------------------------------------------------------------ pages

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, days: int = 30):
        days = days if days in (7, 30, 90) else 30
        recs = store.all()
        cat, m = catalogue(), mins()
        ov = views.overview(recs, cat, m, days)
        flow = charts.flow(ov["n"], ov["flow"], ov["baseline_n"]) if ov["n"] else ""
        bars = charts.risk_bars(ov["by_day"])
        rows = [views.row_view(r) for r in ov["recent"]]
        return page(request, "overview.html", "Overview", ov=ov, flow=Markup(flow), bars=Markup(bars), rows=rows,
                    empty=not recs)

    @app.get("/changes", response_class=HTMLResponse)
    def changes(request: Request, show: str = "all", q: str = "", risk: str = ""):
        rows = [views.row_view(r) for r in store.all()]
        if show == "review":
            rows = [r for r in rows if r["rec"].decision == "pending"]
        elif show in ("fast", "targeted"):
            rows = [r for r in rows if r["path"] == show]
        if risk in RISKS:
            rows = [r for r in rows if r["rec"].risk == risk]
        if q:
            ql = q.lower()
            rows = [r for r in rows if ql in r["rec"].title.lower() or ql in r["rec"].project.lower()
                    or any(ql in c for c in r["cats"])]
        return page(request, "changes.html", "Changes", rows=rows, show=show, q=q, risk=risk)

    @app.get("/changes/{cid}", response_class=HTMLResponse)
    def change_detail(request: Request, cid: int):
        rec = store.get(cid)
        if not rec:
            raise HTTPException(404, "change not found")
        v = views.change_view(rec, catalogue(), mins())
        return page(request, "change.html", "Changes", v=v)

    @app.get("/changes/{cid}/assessment.json")
    def change_json(cid: int):
        rec = store.get(cid)
        if not rec:
            raise HTTPException(404, "change not found")
        return JSONResponse(rec.assessment, headers={"Content-Disposition": f'attachment; filename="assessment-{cid}.json"'})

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

    @app.get("/assess", response_class=HTMLResponse)
    def assess_form(request: Request, sample: str = ""):
        groups: dict[str, list] = {}
        for x in sample_list:
            groups.setdefault(x["group"], []).append(x)
        return page(request, "assess.html", "Assess", groups=groups, sample=sample, max_mb=MAX_DIFF_BYTES // 1_000_000)

    @app.post("/assess")
    async def assess_post(mode: str = Form("paste"), diff: str = Form(""), sample: str = Form(""), title: str = Form(""),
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
            if upload is None:
                raise HTTPException(400, "choose a .patch or .diff file")
            raw = await upload.read(MAX_DIFF_BYTES + 1)
            diff = raw.decode("utf-8", "replace")
            title = title or Path(upload.filename or "upload.patch").stem
        cid = run(diff, title, project, source, description, model)
        return RedirectResponse(f"/changes/{cid}", status_code=303)

    @app.post("/seed")
    def seed(csrf: str = Form("")):
        """Fill an empty platform with real engine assessments of the demo and benchmark samples."""
        check_csrf(csrf)
        picks = [x for x in sample_list if x["id"].startswith("demo:")]
        cases = [x for x in sample_list if x["id"].startswith("case:")]
        picks += cases[:: max(1, len(cases) // 27)][:27]
        now = time.time()
        for i, x in enumerate(picks):
            diff = x["path"].read_text(encoding="utf-8", errors="replace")
            run(diff, x["title"], x["project"], f"sample:{x['id']}", "", "none", created=now - i * 11 * 3600)
        return RedirectResponse(f"/?msg={quote(f'Assessed {len(picks)} sample changes with the rules engine')}", status_code=303)

    @app.get("/policy", response_class=HTMLResponse)
    def policy(request: Request, cats: list[str] = Query(default=[]), risk: str = "high", flags: str = ""):
        cat = catalogue()
        pv = views.policy_view(cat, mins())
        sim = views.simulate(cat, cats or ["authorization"], risk, [f.strip() for f in flags.split(",") if f.strip()])
        known_flags = sorted({f for t in cat.tests.values() for f in t.triggers})
        sim_min = views.minutes_of(sim["baseline"] + [t["id"] for t in sim["added"]], pv["mins"])
        all_min = views.minutes_of(list(cat.tests), pv["mins"])
        return page(request, "policy.html", "Test policy", pv=pv, sim=sim, known_flags=known_flags,
                    flags=flags, sim_min=sim_min, all_min=all_min)

    @app.get("/benchmark", response_class=HTMLResponse)
    def benchmark(request: Request, run_file: str = ""):
        bv = views.benchmark_view(views.benchmark_runs(RESULTS_DIR), run_file or None)
        chart = Markup(charts.dumbbell(bv["compare"])) if bv and bv["compare"] else ""
        return page(request, "benchmark.html", "Benchmark", bv=bv, chart=chart)

    # ------------------------------------------------------------------ JSON API (for CI)

    def check_token(request: Request) -> None:
        if not api_token:
            return
        got = request.headers.get("authorization", "")
        if not hmac.compare_digest(got, f"Bearer {api_token}"):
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
        rec = store.get(cid)
        return {"id": cid, "url": f"/changes/{cid}", "assessment": rec.assessment}

    @app.get("/api/changes/{cid}")
    def api_change(request: Request, cid: int):
        check_token(request)
        rec = store.get(cid)
        if not rec:
            raise HTTPException(404, "change not found")
        return {"id": cid, "title": rec.title, "decision": rec.decision, "assessment": rec.assessment}

    @app.get("/healthz")
    def health():
        return {"ok": True, "changes": store.count(), "models": allowed_models}

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/") or request.url.path.endswith(".json"):
            return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
        return tpl.TemplateResponse(request, "error.html", {"request": request, "active": "", "status": exc.status_code,
                                                            "detail": exc.detail, "pending_n": 0, "models": allowed_models,
                                                            "csrf": "", "msg": ""}, status_code=exc.status_code)

    return app


def _ago(ts: float) -> str:
    d = max(0, time.time() - ts)
    if d < 90:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)}m ago"
    if d < 86400:
        return f"{int(d // 3600)}h ago"
    return f"{int(d // 86400)}d ago"


def serve(host: str = "127.0.0.1", port: int = 8000, models: list[str] | None = None, db: str | None = None) -> None:
    import uvicorn
    uvicorn.run(create_app(Path(db) if db else None, models=models), host=host, port=port, log_level="info")


__all__ = ["create_app", "serve"]
