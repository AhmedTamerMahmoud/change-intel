"""Merge check for JavaScript / TypeScript (plan step 3.1). Throw-away git repos; no network, no model."""

from __future__ import annotations

import pytest

from change_intel import merge_js as J
from change_intel.merge_check import check_merge

from test_merge_check import make_repo  # noqa: E402  (same folder, rootdir-relative import)


def gaps(r: dict) -> list[dict]:
    return [f for f in r["findings"] if f["kind"] == "control_gap"]


EXPRESS = ('import { Router } from "express";\nconst router = Router();\n\n'
           'router.get("/a", (req, res) => res.json(1));\n'
           'router.post("/b", (req, res) => res.json(2));\n'
           'router.delete("/c/:id", (req, res) => res.json(3));\n\n// more\n\nexport default router;\n')


def guarded(src: str, mw: str, *paths: str) -> str:
    for p in paths:
        src = src.replace(f'("{p}", (req', f'("{p}", {mw}, (req')
    return src


def with_new(src: str, line: str) -> str:
    return src.replace("\nexport default router;", line + "\n\nexport default router;")


# =========================================================================== scanner and parsers

def test_mask_hides_comments_strings_and_regex_but_keeps_offsets():
    src = 'const a = "x(y"; // router.get("/c", h)\nconst r = /a\\/(b/g; /* app.post("/d", h) */ const t = `p ${q}`;\n'
    m, lits = J.mask(src)
    assert len(m) == len(src) and m.count("\n") == src.count("\n")
    assert "router.get" not in m and "app.post" not in m and "(y" not in m and "\\/(b" not in m
    assert "x(y" in lits.values()


def test_express_routes_controls_and_mounts():
    src = ('router.use(express.json());\nrouter.get("/a", requireAuth, (req, res) => 1);\n'
           'router.post("/b", [requireAuth, csrf()], handler);\nrouter.use(requireAuth);\n'
           'router.get(`/c`, h);\nrouter.all("/d", utils.asyncHandler(h));\n')
    rs = J.routes("src/r.js", src)
    assert rs["router.get /a"].controls == ["requireAuth"] and rs["router.get /a"].methods == {"GET"}
    assert rs["router.post /b"].controls == ["requireAuth", "csrf"]
    assert rs["router.get /c"].inherited == {"requireAuth"} and rs["router.get /c"].controls == []
    assert rs["router.all /d"].methods is None and rs["router.all /d"].controls == []


@pytest.mark.parametrize("line", [
    'axios.get("/api/x", { params: { a: 1 } });',      # a client call: options object last
    'const v = map.get("k");',                         # one argument
    'res.get("content-type");',
    'const n = cache.get("/x", fallback);',            # a container object
])
def test_client_and_container_calls_are_not_routes(line):
    assert J.routes("src/x.js", line + "\n") == {}


def test_fastify_hooks_and_hono_middleware():
    src = ('fastify.get("/o", { preHandler: [fastify.authenticate, rateLimit] }, async () => []);\n'
           'fastify.post("/p", { onRequest: verifyJwt }, async () => 1);\n'
           'app.get("/h", bearerAuth({ token }), (c) => c.json(1));\n')
    rs = J.routes("src/x.ts", src)
    assert rs["fastify.get /o"].controls == ["fastify.authenticate", "rateLimit"]
    assert rs["fastify.post /p"].controls == ["verifyJwt"]
    assert rs["app.get /h"].controls == ["bearerAuth"]


def test_nest_methods_guards_and_class_decorators():
    src = ('@Controller("n")\n@UseGuards(ThrottlerGuard)\nexport class C {\n  @Get()\n  @UseGuards(AuthGuard("jwt"), RolesGuard)\n'
           '  @Roles("admin")\n  @ApiOperation({ summary: "x" })\n  @SerializeOptions({})\n  all(@Query() q: Q) { return 1; }\n\n'
           '  @Post(":id")\n  async create(@Param("id") id: string) { if (x) { y(); } }\n}\n')
    rs = J.routes("src/n.controller.ts", src)
    a, c = rs["Get  all"], rs["Post :id create"]
    assert a.controls == ["UseGuards(AuthGuard)", "UseGuards(RolesGuard)", "Roles"] and a.methods == {"GET"}
    assert c.controls == [] and c.inherited == {"UseGuards(ThrottlerGuard)"}


def test_next_route_handlers():
    app = ('export const GET = withAuth(async (req: Request) => Response.json([]));\n'
           'export async function DELETE(_r: Request, { params }: { params: { id: string } }) {\n'
           '  const session = await auth();\n  return Response.json(1);\n}\n'
           'export const PATCH = withAxiom(async () => Response.json(1));\n')
    rs = J.routes("apps/web/app/api/n/[id]/route.ts", app)
    assert rs["apps/web/app/api/n/[id]/route.ts GET"].controls == ["withAuth"]
    assert rs["apps/web/app/api/n/[id]/route.ts DELETE"].controls == ["auth"]
    assert rs["apps/web/app/api/n/[id]/route.ts PATCH"].controls == []     # a logging wrapper is not a control
    pages = ('async function handler(req, res) { const s = await getServerSession(req, res, o); res.json(1) }\n'
             'export default withSession(handler);\n')
    assert J.routes("pages/api/me.ts", pages)["pages/api/me.ts default"].controls == ["withSession", "getServerSession"]
    assert J.route_scope("apps/web/app/api/n/[id]/route.ts") == "apps/web/app/api"
    assert J.in_scope("apps/web/app/api/x/route.ts", "apps/web/app/api")
    assert not J.in_scope("other/app/api/x/route.ts", "apps/web/app/api")


def test_signatures():
    sig = J.signatures('export function getNote(id: string, owner?: string) {}\n'
                       'export const canEdit = async (user: User, note = null, ...rest) => {};\n'
                       'export default function sign<T>(key, value: T): string { return ""; }\n'
                       'export const x = foo(1, 2);\n')
    assert sig["getNote"] | {} == {**sig["getNote"], "required": 1, "total": 2, "rest": False}
    assert (sig["canEdit"]["required"], sig["canEdit"]["rest"]) == (1, True)
    assert sig["sign"]["required"] == 2 and "x" not in sig
    assert J.calls("getNote(a);\nx.getNote(1);\nfunction getNote(a) {}\nnew canEdit(...b);\n", {1, 2, 3, 4},
                   {"getNote", "canEdit"}) == [("getNote", 1, 1), ("canEdit", 4, None)]


# =========================================================================== whole merge check

def test_express_rollout_vs_new_route(tmp_path):
    a = guarded(EXPRESS, "requireAuth", "/a", "/b", "/c/:id")
    b = with_new(EXPRESS, 'router.get("/export", (req, res) => res.json(all()));')
    r = check_merge(make_repo(tmp_path, {"web/r.js": EXPRESS}, {"web/r.js": a}, {"web/r.js": b}), "a", "b")
    g = gaps(r)
    assert r["clean_merge"] and g and "requireAuth" in g[0]["title"] and "/export" in g[0]["title"]
    assert g[0]["category"] == "authorization" and r["verdict"] == "block"


@pytest.mark.parametrize("new_line, flagged", [
    ('router.get("/n", (req, res) => 1);', False),                    # CSRF rolled out on writes; a read is fine
    ('router.put("/n", (req, res) => 1);', True),
    ('router.all("/n", (req, res) => 1);', True),                     # any method
    ('router.post("/n", csrfProtection, (req, res) => 1);', False),   # has it
    ('router.use(csrfProtection);\nrouter.post("/n", (req, res) => 1);', False),   # mounted before it
])
def test_express_methods_and_mounts(tmp_path, new_line, flagged):
    a = guarded(EXPRESS, "csrfProtection", "/b", "/c/:id")
    repo = make_repo(tmp_path, {"web/r.js": EXPRESS}, {"web/r.js": a}, {"web/r.js": with_new(EXPRESS, new_line)})
    assert bool(gaps(check_merge(repo, "a", "b"))) is flagged


def test_login_rolled_out_on_reads_is_needed_on_a_new_write(tmp_path):
    """The 19 Nov method rule ("no shared method") hid this: login added to GET routes, a new DELETE route without it."""
    base = 'router.get("/a", (req, res) => 1);\nrouter.get("/b", (req, res) => 2);\n\n// more\n\nexport default router;\n'
    a = guarded(base, "requireAuth", "/a", "/b")
    b = with_new(base, 'router.delete("/a", (req, res) => 0);')
    assert gaps(check_merge(make_repo(tmp_path, {"web/r.js": base}, {"web/r.js": a}, {"web/r.js": b}), "a", "b"))


def test_python_login_on_reads_new_delete_route(tmp_path):
    routes = ('from flask import Flask\napp = Flask(__name__)\n\n\n@app.get("/a")\ndef a():\n    return "a"\n\n\n'
              '@app.get("/b")\ndef b():\n    return "b"\n')
    g = routes.replace("def a", "@login_required\ndef a").replace("def b", "@login_required\ndef b")
    new = routes + '\n\n@app.delete("/a")\ndef drop():\n    return "x"\n'
    assert gaps(check_merge(make_repo(tmp_path, {"app.py": routes}, {"app.py": g}, {"app.py": new}), "a", "b"))


def test_one_route_is_not_a_rollout_and_other_folder_is_out_of_scope(tmp_path):
    one = guarded(EXPRESS, "requireAuth", "/a")
    b = with_new(EXPRESS, 'router.get("/n", (req, res) => 1);')
    assert not gaps(check_merge(make_repo(tmp_path, {"web/r.js": EXPRESS}, {"web/r.js": one}, {"web/r.js": b}), "a", "b"))
    tmp2 = tmp_path / "2"
    tmp2.mkdir()
    a = guarded(EXPRESS, "requireAuth", "/a", "/b")
    repo = make_repo(tmp2, {"web/r.js": EXPRESS, "other/r.js": EXPRESS}, {"web/r.js": a},
                     {"other/r.js": with_new(EXPRESS, 'router.get("/n", (req, res) => 1);')})
    assert not gaps(check_merge(repo, "a", "b"))


def test_test_files_are_ignored(tmp_path):
    a = guarded(EXPRESS, "requireAuth", "/a", "/b")
    repo = make_repo(tmp_path, {"web/r.js": EXPRESS}, {"web/r.js": a},
                     {"web/r.test.js": 'router.get("/fake", (req, res) => 1);\n'})
    assert not gaps(check_merge(repo, "a", "b"))


NEST = ('import { Controller, Get, Post } from "@nestjs/common";\n\n@Controller("n")\nexport class C {\n'
        '  @Get()\n  all() {\n    return 1;\n  }\n\n  @Post()\n  create() {\n    return 2;\n  }\n\n  // more\n}\n')


@pytest.mark.parametrize("b_src, flagged", [
    (NEST.replace("  // more\n", '  // more\n  @Delete(":id")\n  remove() {\n    return 3;\n  }\n'), True),
    (NEST.replace("  // more\n", '  // more\n  @Delete(":id")\n  @UseGuards(AuthGuard("jwt"))\n  remove() {\n    return 3;\n  }\n'), False),
    (NEST.replace('@Controller("n")\n', '@Controller("n")\n@UseGuards(AuthGuard("jwt"))\n').replace(
        "  // more\n", '  // more\n  @Delete(":id")\n  remove() {\n    return 3;\n  }\n'), False),
])
def test_nest_guard_rollout(tmp_path, b_src, flagged):
    a = NEST.replace("  @Get()\n", '  @Get()\n  @UseGuards(AuthGuard("jwt"))\n').replace(
        "  @Post()\n", '  @Post()\n  @UseGuards(AuthGuard("jwt"))\n')
    p = "src/n/n.controller.ts"
    assert bool(gaps(check_merge(make_repo(tmp_path, {p: NEST}, {p: a}, {p: b_src}), "a", "b"))) is flagged


def test_next_wrapper_rollout_vs_new_route_file(tmp_path):
    h = "export async function GET() {\n  return Response.json([]);\n}\n"
    w = "export const GET = withAuth(async () => {\n  return Response.json([]);\n});\n"
    base = {"app/api/a/route.ts": h, "app/api/b/route.ts": h}
    repo = make_repo(tmp_path, base, {"app/api/a/route.ts": w, "app/api/b/route.ts": w}, {"app/api/c/route.ts": h})
    g = gaps(check_merge(repo, "a", "b"))
    assert g and "withAuth" in g[0]["title"] and "app/api/c/route.ts GET" in g[0]["title"]


def test_signature_mismatch_js(tmp_path):
    lib = "export function getNote(id) {\n  return notes.get(id);\n}\n"
    new = "export function getNote(id, user) {\n  return notes.get(id);\n}\n"
    repo = make_repo(tmp_path, {"src/store.js": lib}, {"src/store.js": new},
                     {"src/share.js": 'import { getNote } from "./store.js";\nexport const s = (id) => getNote(id);\n'})
    f = [f for f in check_merge(repo, "a", "b")["findings"] if f["kind"] == "signature_mismatch"]
    assert f and "getNote" in f[0]["title"] and f[0]["severity"] == "medium"


@pytest.mark.parametrize("new_lib, call", [
    ("export function getNote(id, user = null) {\n  return 1;\n}\n", "getNote(id)"),     # optional: still fits
    ("export function getNote(id, user) {\n  return 1;\n}\n", "getNote(id, u)"),         # fits the new one
    ("export function getNote(id, user) {\n  return 1;\n}\n", "getNote(...args)"),       # spread: cannot tell
    ("export function getNote(id, user) {\n  return 1;\n}\n", "api.getNote(id)"),        # a method of something else
])
def test_signature_not_flagged(tmp_path, new_lib, call):
    lib = "export function getNote(id) {\n  return 1;\n}\n"
    repo = make_repo(tmp_path, {"src/store.js": lib}, {"src/store.js": new_lib},
                     {"src/share.js": f'import {{ getNote }} from "./store.js";\nexport const s = (id, u, args) => {call};\n'})
    assert not [f for f in check_merge(repo, "a", "b")["findings"] if f["kind"] == "signature_mismatch"]


# =========================================================================== review fixes (20 Nov)

def test_a_router_named_api_is_parsed_and_clients_still_are_not():
    assert "api.get /a" in J.routes("r.js", 'const api = express.Router();\napi.get("/a", requireAuth, (q, s) => 1);\n')
    assert J.routes("r.js", 'axios.get("/x", { params: 1 });\napiClient.get("/y", cb);\n') == {}


def test_path_scoped_use_only_covers_its_prefix():
    rs = J.routes("r.js", 'app.use("/admin", requireAuth);\napp.post("/account/delete", h);\n'
                          'app.get("/admin/x", h);\napp.get("/administrator", h);\napp.get("/admin", h);\n')
    assert rs["app.post /account/delete"].inherited == set() and rs["app.get /administrator"].inherited == set()
    assert rs["app.get /admin/x"].inherited == {"requireAuth"} and rs["app.get /admin"].inherited == {"requireAuth"}


def test_typescript_generics_and_function_types_in_parameters():
    sig = J.signatures("export function load(opts: Record<string, string>) {}\n"
                       "export function f(cb: (x: number) => void = noop) {}\n"
                       "export function g(a: Map<string, Array<number>>, b?: string) {}\n")
    assert (sig["load"]["required"], sig["load"]["total"]) == (1, 1)
    assert sig["f"]["required"] == 0 and (sig["g"]["required"], sig["g"]["total"]) == (1, 2)


def test_control_gap_evidence_names_the_files_x_changed(tmp_path):
    h = "export async function GET() {\n  return Response.json([]);\n}\n"
    w = "export const GET = withAuth(async () => {\n  return Response.json([]);\n});\n"
    repo = make_repo(tmp_path, {"app/api/a/route.ts": h, "app/api/b/route.ts": h},
                     {"app/api/a/route.ts": w, "app/api/b/route.ts": w}, {"app/api/c/route.ts": h})
    g = gaps(check_merge(repo, "a", "b"))
    assert g and g[0]["evidence"][1]["file"] == "app/api/a/route.ts, app/api/b/route.ts"
