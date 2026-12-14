"""Change facts (facts.py) and fact-triggered tests (policy.py, guard.py). No network."""

from __future__ import annotations

import pytest

from change_intel.change import Change
from change_intel.facts import dependency_changes, extract, summary
from change_intel.guard import check_invariants, finalize
from change_intel.policy import Catalogue, TestSpec
from change_intel.config import POLICY_FILE
from change_intel.policy import load_catalogue


def diff(path: str, body: str, new: bool = False) -> str:
    head = f"diff --git a/{path} b/{path}\n"
    head += ("new file mode 100644\n--- /dev/null\n" if new else f"--- a/{path}\n") + f"+++ b/{path}\n"
    return head + body


def deps_of(text: str) -> dict:
    return {(d["change"], d["name"]): d for f in Change.from_text(text).files for d in dependency_changes(f)}


def test_requirements_added_upgraded_removed():
    d = deps_of(diff("requirements.txt", "@@ -1,3 +1,3 @@\n flask==3.1.2\n-werkzeug==3.1.8\n-six\n"
                     "+Werkzeug==3.1.9\n+PyJWT[crypto]>=2.10\n"))
    assert d[("upgraded", "werkzeug")]["from"] == "3.1.8" and d[("upgraded", "werkzeug")]["version"] == "3.1.9"
    assert d[("added", "pyjwt")]["version"] == "2.10"
    assert ("removed", "six") in d
    assert not any(k[1] == "flask" for k in d)  # context line: unchanged


def test_requirements_downgrade_and_comments():
    d = deps_of(diff("requirements/prod.txt", "@@ -1,2 +1,2 @@\n # pinned\n-django==5.1.4\n+django==4.2.17\n"))
    assert ("downgraded", "django") in d


def test_package_json_with_and_without_section_header():
    with_header = diff("package.json", '@@ -5,6 +5,7 @@\n   "dependencies": {\n     "express": "^4.21.2",\n'
                                       '+    "jsonwebtoken": "9.0.2",\n     "lodash": "4.17.21"\n   },\n'
                                       '   "scripts": {\n+    "lint": "eslint ."\n')
    d = deps_of(with_header)
    assert ("added", "jsonwebtoken") in d and not any(k[1] == "lint" for k in d)
    mid_file = diff("package.json", '@@ -9,3 +9,4 @@\n     "lodash": "4.17.21",\n+    "axios": "1.7.9",\n'
                                    '+    "version": "2.0.0",\n+    "test": "jest"\n')
    d = deps_of(mid_file)
    assert ("added", "axios") in d
    assert not any(k[1] in ("version", "test") for k in d)


def test_go_mod_pom_gradle_gemfile_cargo_pyproject():
    d = deps_of(diff("go.mod", "@@ -3,4 +3,4 @@\n require (\n-\tgithub.com/gin-gonic/gin v1.9.1\n"
                               "+\tgithub.com/gin-gonic/gin v1.10.0\n+\tgolang.org/x/crypto v0.31.0 // indirect\n )\n"))
    assert ("upgraded", "github.com/gin-gonic/gin") in d and ("added", "golang.org/x/crypto") in d
    d = deps_of(diff("pom.xml", "@@ -20,5 +20,5 @@\n     <dependency>\n       <groupId>io.jsonwebtoken</groupId>\n"
                                "       <artifactId>jjwt</artifactId>\n-      <version>0.9.1</version>\n"
                                "+      <version>0.12.6</version>\n     </dependency>\n"))
    assert d[("upgraded", "io.jsonwebtoken:jjwt")]["from"] == "0.9.1"
    d = deps_of(diff("build.gradle", "@@ -1,2 +1,3 @@\n dependencies {\n"
                                     "+    implementation 'org.yaml:snakeyaml:1.33'\n }\n"))
    assert ("added", "org.yaml:snakeyaml") in d
    d = deps_of(diff("Gemfile", "@@ -1,2 +1,3 @@\n gem 'rails', '7.1.0'\n+gem \"devise\", \"4.9.4\"\n"))
    assert d[("added", "devise")]["version"] == "4.9.4"
    d = deps_of(diff("Cargo.toml", "@@ -1,5 +1,6 @@\n [package]\n name = \"app\"\n version = \"0.1.0\"\n"
                                   " [dependencies]\n+serde = { version = \"1.0.217\", features = [\"derive\"] }\n"))
    assert d[("added", "serde")]["version"] == "1.0.217" and not any(k[1] in ("name", "version") for k in d)
    d = deps_of(diff("pyproject.toml", '@@ -1,6 +1,7 @@\n [project]\n-version = "0.1.0"\n+version = "0.2.0"\n'
                                       ' dependencies = [\n     "httpx>=0.28",\n+    "pyyaml>=6.0.2",\n ]\n'))
    assert ("added", "pyyaml") in d and not any(k[1] in ("version", "httpx") for k in d)


def test_new_manifest_counts_everything_as_added():
    d = deps_of(diff("requirements.txt", "@@ -0,0 +1,2 @@\n+flask==3.1.2\n+gunicorn==23.0.0\n", new=True))
    assert {k for k in d} == {("added", "flask"), ("added", "gunicorn")}


def test_flags_for_files():
    text = (diff("Dockerfile", "@@ -1,2 +1,2 @@\n-FROM python:3.11-slim\n+FROM python:3.12-slim\n RUN pip install .\n")
            + diff("infra/main.tf", "@@ -1 +1,2 @@\n resource \"aws_s3_bucket\" \"b\" {}\n+# tag\n")
            + diff("k8s/deploy.yaml", "@@ -0,0 +1,3 @@\n+apiVersion: apps/v1\n+kind: Deployment\n+metadata: {}\n", new=True)
            + diff(".github/workflows/ci.yml", "@@ -1 +1,2 @@\n on: push\n+permissions: {}\n")
            + diff("package-lock.json", "@@ -1 +1 @@\n-{}\n+{ }\n")
            + diff("api/openapi.yaml", "@@ -1 +1,2 @@\n openapi: 3.1.0\n+info: {}\n")
            + diff("app/views.py", "@@ -1 +1,2 @@\n import os\n+x = 1\n"))
    f = extract(Change.from_text(text))
    for flag in ("dockerfile", "dockerfile.base_image", "iac", "iac.terraform", "iac.kubernetes", "ci",
                 "ci.github_actions", "deps.lockfile", "deps.changed", "openapi", "lang:python"):
        assert flag in f["flags"], flag
    assert "deps.added" not in f["flags"]
    assert f["languages"] == ["python"]
    assert "base image" in summary(f) and "lock file" in summary(f)


def test_readme_only_change_has_no_flags():
    assert extract(Change.from_text(diff("README.md", "@@ -1 +1 @@\n-a\n+b\n")))["flags"] == []


# --------------------------------------------------------------------------- triggers + guard

def _cat() -> Catalogue:
    tests = {b: TestSpec(b, (), "none") for b in ("sast_semgrep", "sca_trivy", "secrets_gitleaks")}
    tests["sca_new_packages"] = TestSpec("sca_new_packages", (), "medium", triggers=("deps.added",))
    tests["sca_osv_scanner"] = TestSpec("sca_osv_scanner", ("dependencies",), "low", triggers=("deps.changed",))
    tests["authz"] = TestSpec("authz", ("authorization",), "low")
    return Catalogue(("sast_semgrep", "sca_trivy", "secrets_gitleaks"), tests, "test")


def test_triggered_tests_are_added_without_any_signal():
    facts = {"flags": ["deps.added", "deps.changed"], "reasons": {"deps.added": "PyPI pyjwt 2.10 added"}}
    a, _ = finalize("c", [], _cat(), "none", facts=facts)
    ids = {t["id"]: t["reason"] for t in a["tests"]["added"]}
    assert set(ids) == {"sca_new_packages", "sca_osv_scanner"}
    assert "pyjwt" in ids["sca_new_packages"] and a["risk_level"] == "none" and a["facts"] == facts


def test_model_cannot_drop_a_triggered_test():
    verdict = {"risk_level": "none", "security_relevant": False, "categories": [], "explanation": "fine",
               "suggested_tests": []}
    a, _ = finalize("c", [], _cat(), "m", verdict, facts={"flags": ["deps.added"], "reasons": {}})
    assert [t["id"] for t in a["tests"]["added"]] == ["sca_new_packages"]
    a["tests"]["added"] = []
    with pytest.raises(AssertionError, match="fact-triggered"):
        check_invariants(a, _cat())


def test_real_catalogue_triggers():
    cat = load_catalogue(POLICY_FILE)
    hits = cat.triggered_by(["deps.added", "deps.changed"])
    assert {"sca_new_packages", "sca_osv_scanner", "sca_trivy_all"} <= set(hits)
    assert "container_trivy_image" in cat.triggered_by(["dockerfile"])
    assert "ci_actionlint_zizmor" in cat.triggered_by(["ci.github_actions"])
    assert set(cat.triggered_by(["lang:python"])) == {"sast_bandit", "sast_lang_python"}
    assert set(cat.triggered_by(["lang:typescript"])) == {"sast_lang_javascript"}
    assert set(cat.triggered_by(["lang:kotlin"])) == {"sast_lang_java"}
    assert set(cat.triggered_by(["lang:go"])) == {"sast_lang_go"}
    assert set(cat.triggered_by(["lang:php"])) == {"sast_lang_php"}
    assert cat.triggered_by(["lang:ruby", "lang:html", "lang:shell"]) == {}
    assert not set(cat.baseline) & set(cat.triggered_by(["deps.changed", "dockerfile", "iac", "ci.github_actions"]))


def _real_assess(path: str, body: str, new: bool = True):
    cat = load_catalogue(POLICY_FILE)
    facts = extract(Change.from_text(diff(path, body, new=new)))
    return finalize("c", [], cat, "none", facts=facts)[0]


@pytest.mark.parametrize("path,body,expected", [
    ("api/server.ts", "@@ -0,0 +1 @@\n+export const x = 1;\n", {"sast_lang_javascript"}),
    ("cmd/main.go", "@@ -0,0 +1 @@\n+package main\n", {"sast_lang_go"}),
    ("app/Main.kt", "@@ -0,0 +1 @@\n+fun main() {}\n", {"sast_lang_java"}),
    ("app/util.py", "@@ -0,0 +1 @@\n+x = 1\n", {"sast_lang_python", "sast_bandit"}),
])
def test_code_change_triggers_language_tests_at_risk_none(path, body, expected):
    a = _real_assess(path, body)
    assert a["risk_level"] == "none"
    assert {t["id"] for t in a["tests"]["added"]} == expected


def test_readme_only_diff_triggers_nothing():
    a = _real_assess("README.md", "@@ -1 +1 @@\n-a\n+b\n", new=False)
    assert a["tests"]["added"] == []


def test_every_catalogue_trigger_is_a_known_flag():
    """Catches typos: a trigger that facts.py can never emit would silently never fire."""
    from change_intel.facts import FLAG_DOCS, LANGUAGES
    langs = set(LANGUAGES.values())
    cat = load_catalogue(POLICY_FILE)
    for t in cat.tests.values():
        for trig in t.triggers:
            if trig.startswith("lang:"):
                assert trig[5:] in langs, f"{t.id}: {trig} is not a language facts.py can emit"
            else:
                assert trig in FLAG_DOCS, f"{t.id}: unknown trigger {trig}"


# --------------------------------------------------------------------------- routes and templates (phase 4)

def flags_of(text: str) -> set[str]:
    return set(extract(Change.from_text(text))["flags"])


@pytest.mark.parametrize("path,line", [
    ("app/views.py", '@app.get("/api/notes/search")'),
    ("app/api.py", "@router.post('/items/{item_id}')"),
    ("app/web.py", "app.add_url_rule('/x', view_func=x)"),
    ("shop/urls.py", '    path("orders/<int:pk>/", views.order_detail),'),
    ("routes/api/tags.js", "router.get('/', function (req, res) {"),
    ("server.ts", "app.use('/api/login', rateLimit({ max: 20 }))"),
    ("src/users.controller.ts", "  @Post(':id/roles')"),
    ("src/main/java/a/UserController.java", '    @GetMapping("/users/{id}")'),
    ("src/main/kotlin/a/Api.kt", '    @DeleteMapping("/users/{id}")'),
    ("cmd/server/main.go", '\tr.GET("/healthz", health)'),
    ("routes/web.php", "Route::post('/login', [AuthController::class, 'login']);"),
    ("config/routes.rb", "  resources :orders, only: [:show]"),
    ("Controllers/UsersController.cs", '    [HttpGet("{id}")]'),
    ("Program.cs", 'app.MapPost("/login", Login);'),
])
def test_route_lines_are_detected(path, line):
    assert "routes" in flags_of(diff(path, f"@@ -1,1 +1,2 @@\n x = 1\n+{line}\n"))


@pytest.mark.parametrize("path,line", [
    ("app/cache.py", "value = cache.get(key)"),                    # not a route
    ("app/models.py", '    path("orders/<int:pk>/", views.x),'),  # Django syntax outside urls.py
    ("lib/http.js", "const r = await client.get(url)"),          # no path string literal
    ("app/models.rb", "  get_user(id)"),                          # Rails DSL outside routes.rb
    ("Mapper.cs", "var dto = mapper.Map(src);"),                  # AutoMapper, not a minimal API
    ("tests/test_api.py", '@app.get("/x")'),                       # test files do not count
    ("src/api.test.ts", "app.get('/x', h)"),
    ("docs/example.py", '@app.get("/x")'),
    ("app/views.py", '# @app.get("/old")'),                        # commented out
])
def test_non_route_lines_are_ignored(path, line):
    assert "routes" not in flags_of(diff(path, f"@@ -1,1 +1,2 @@\n x = 1\n+{line}\n"))


def test_route_context_lines_do_not_count():
    """Only added/removed lines: an unchanged route next to an edit is not a route change."""
    text = diff("app/views.py", '@@ -1,3 +1,3 @@\n @app.get("/x")\n def x():\n-    return 1\n+    return 2\n')
    assert "routes" not in flags_of(text)


def test_removed_route_counts():
    assert "routes" in flags_of(diff("app.py", '@@ -1,2 +1,1 @@\n x = 1\n-@app.post("/admin/export")\n'))


@pytest.mark.parametrize("path,line,hit", [
    ("templates/index.html", "  <h1>Your notes</h1>", False),                          # static text
    ("templates/index.html", "  <title>Notes · private notebook</title>", False),
    ("templates/index.html", "  <p>{{ note.body }}</p>", True),                        # renders data
    ("templates/index.html", "  {{ note.body | safe }}", True),                        # raw output
    ("templates/base.html", '  <script src="/static/app.js"></script>', True),
    ("templates/login.html", '  <form method="post" action="/login">', True),
    ("views/item.ejs", "<%- item.description %>", True),
    ("src/App.vue", '<div v-html="html"></div>', True),
    ("templates/x.html", '<a href="{{ next }}">back</a>', True),
    ("templates/x.html", '<img src="/logo.png" onerror="x()">', True),               # event handler
    ("tests/fixtures/page.html", "<p>{{ x }}</p>", False),                             # fixture
    ("README.md", "{{ x }}", False),                                                   # not a template
])
def test_template_lines(path, line, hit):
    assert ("templates" in flags_of(diff(path, f"@@ -1,1 +1,2 @@\n x\n+{line}\n"))) is hit


def test_demo_patches_route_and_template_facts():
    """Demo 01 (text-only template edit) stays on the fast path; demo 05 (new endpoint + OpenAPI) gets the
    routes and openapi facts that select the ZAP scans."""
    from pathlib import Path
    patches = Path(__file__).resolve().parents[2] / "demo" / "patches"
    f01 = extract(Change.from_diff(patches / "01-benign.patch"))["flags"]
    assert "templates" not in f01 and "routes" not in f01
    f05 = extract(Change.from_diff(patches / "05-new-endpoint.patch"))["flags"]
    assert {"routes", "openapi"} <= set(f05)


def test_route_and_template_facts_trigger_the_zap_tests():
    cat = load_catalogue(POLICY_FILE)
    trig = lambda flags: {t for t, spec in cat.tests.items() if set(spec.triggers) & set(flags)}  # noqa: E731
    assert {"dast_zap_baseline", "dast_zap_api"} <= trig(["routes"])
    assert "dast_zap_baseline" in trig(["templates"]) and "dast_zap_api" not in trig(["templates"])
    assert "dast_zap_full" not in trig(["routes", "templates", "openapi"])  # active scan: high risk only


def test_every_catalogue_test_has_an_estimated_runtime():
    cat = load_catalogue(POLICY_FILE)
    missing = [t for t in cat.tests.values() if t.est_minutes <= 0]
    assert missing == [], [t.id for t in missing]
    assert cat.minutes(cat.baseline) < cat.all_minutes()
    assert cat.minutes(["sast_semgrep", "sast_semgrep", "no_such_test"]) == cat.tests["sast_semgrep"].runtime_minutes


def test_measured_minutes_replace_the_estimate_and_a_broken_file_is_ignored(tmp_path):
    from change_intel.policy import load_catalogue as load
    (tmp_path / "tests.toml").write_text(POLICY_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    est = load(tmp_path / "tests.toml")
    assert est.measured() == [] and est.minutes(["sast_semgrep"]) == est.tests["sast_semgrep"].est_minutes
    (tmp_path / "measured_minutes.toml").write_text("[tests.sast_semgrep]\nminutes = 0.3\n", encoding="utf-8")
    cat = load(tmp_path / "tests.toml")
    assert cat.measured() == ["sast_semgrep"] and cat.minutes(["sast_semgrep"]) == 0.3
    (tmp_path / "measured_minutes.toml").write_text("not toml [", encoding="utf-8")
    assert load(tmp_path / "tests.toml").measured() == []


def test_every_catalogue_test_has_a_measured_runtime():
    """Plan step 5.1: policy/measured_minutes.toml (ci/measure/durations.py) covers the whole catalogue."""
    cat = load_catalogue(POLICY_FILE)
    assert cat.measured() == sorted(cat.tests)
    assert all(t.runtime_minutes == t.measured_minutes for t in cat.tests.values())


# ---------------------------------------------------------------- direction of a change (plan step 2.3)
from change_intel.facts import check_changes  # noqa: E402

ROUTE_GUARD_REMOVED = diff("routes/notes.js", "@@ -10,3 +10,3 @@\n const x = 1\n"
                           "-router.get('/all', requireRole('admin'), async (req, res) => {\n"
                           "+router.get('/all', async (req, res) => {\n   res.json(await all())\n")


def test_check_removed_from_a_line_that_stays():
    c = check_changes(Change.from_text(ROUTE_GUARD_REMOVED))
    assert [i["name"] for i in c["removed"]] == ["requireRole", "admin"]  # the role argument goes too
    assert c["removed"][0]["file"] == "routes/notes.js" and c["removed"][0]["line"] == 11
    assert c["added"] == [] and c["removed_count"] == 2


def test_reversed_change_swaps_sides():
    fix = diff("app.py", "@@ -1,2 +1,4 @@\n def view(order):\n+    if order.user_id != current_user.id:\n"
                         "+        abort(403)\n     return order\n")
    c = check_changes(Change.from_text(fix))
    assert c["removed"] == [] and {i["name"] for i in c["added"]} >= {"current_user", "user_id", "403"}


def test_moved_or_reformatted_check_cancels_out():
    moved = diff("app.py", "@@ -1,4 +1,4 @@\n-@login_required\n def a():\n     pass\n+@login_required\n def b():\n")
    assert check_changes(Change.from_text(moved))["removed"] == []


def test_tests_docs_imports_and_comments_are_ignored():
    text = (diff("tests/test_auth.py", "@@ -1,1 +1,1 @@\n-    verify_token(t)\n+    pass\n")
            + diff("README.md", "@@ -1,1 +1,1 @@\n-Use requireRole for admins\n+Text\n")
            + diff("app.js", "@@ -1,2 +1,1 @@\n-const { requireRole } = require('./auth')\n-// checks the admin role\n x()\n"))
    c = check_changes(Change.from_text(text))
    assert c["removed"] == [] and c["added"] == []


def test_checks_reach_the_summary_but_not_the_flags():
    f = extract(Change.from_text(ROUTE_GUARD_REMOVED))
    assert "only the OLD code has" in summary(f) and "requireRole (routes/notes.js:11)" in summary(f)
    assert "checks.access" in f["flags"]  # requireRole is an access check (plan step 2.2 trigger); never a floor


# ---------------------------------------------------------------- access-check trigger (plan step 2.2)
@pytest.mark.parametrize("line,fires", [
    ("    if not request.user.has_permission('orders.view'):", True),
    ("@PreAuthorize(\"hasRole('ADMIN')\")", True),
    ("    if not is_owner(request.user, order): raise Http404", True),
    ("    post.authors = load_authors(post)", False),        # authors is not auth
    ("app.use(cors({ AllowOrigins: '*' }))", False),        # allow lists are also CORS / hosts / input
    ("    validate_request_keyword_denylist(body)", False),
    # review fixes (20 Nov): authorize-words and names that are not "check names" for the model
    ("    if (!isAuthorized(user)) return res.sendStatus(403);", True),
    ("    requireLogin(req);", True),
    ("    if not has_access(user, doc): abort(404)", True),
    ("    checkAcl(user, 'notes:write')", True),
    ("    book.author = form.author", False),
])
def test_access_check_trigger(line, fires):
    f = extract(Change.from_text(diff("app/views.py", f"@@ -1,2 +1,1 @@\n-{line}\n x = 1\n")))
    assert ("checks.access" in f["flags"]) is fires


def test_access_check_trigger_adds_the_two_user_test():
    cat = load_catalogue(POLICY_FILE)
    assert "authz_two_user_tests" in cat.triggered_by(["checks.access"])


# ---------------------------------------------------------------- file-path guard trigger (plan step 2.2)
@pytest.mark.parametrize("path,line,fires", [
    ("gradio/utils.py", "    if any(is_in_or_equal(path, b) for b in blocked_paths):", True),
    ("server/handlers.py", "    validate_path_is_safe(artifact_path)", True),
    ("src/event.ts", "const DOT_SEGMENT_RE = /(?:^|\\/)\\.{1,2}(?:\\/|$)/", True),
    ("app/files.py", "    return send_file(safe_join(ROOT, name))", True),
    ("app/files.py", "    path = os.path.join(base, name)", False),          # a plain join is not a guard
    ("src/app.js", "const views = path.join(__dirname, '../views')", False),  # a relative path is not a `..` check
    ("tests/test_files.py", "    assert not is_path_safe('../x')", False),    # tests are skipped
    ("src/files.js", "// allowed_paths are checked in the router", False),     # comments are skipped
])
def test_path_guard_trigger(path, line, fires):
    f = extract(Change.from_text(diff(path, f"@@ -1,1 +1,1 @@\n-{line}\n+x = 1\n")))
    assert ("checks.path_guard" in f["flags"]) is fires


def test_path_guard_trigger_adds_the_two_user_test():
    assert "authz_two_user_tests" in load_catalogue(POLICY_FILE).triggered_by(["checks.path_guard"])


# ---------------------------------------------------------------- new dependency no changed code uses (plan step 2.5)
def test_unused_new_dependency_is_listed_for_the_model():
    req = diff("requirements.txt", "@@ -1,1 +1,2 @@\n flask==3.1.2\n+python-jose==3.4.0\n")
    f = extract(Change.from_text(req))
    assert f["deps"]["unused"] == ["python-jose"]
    assert "no changed code line uses" in summary(f)
    used = req + diff("app/tokens.py", "@@ -1,1 +1,2 @@\n x = 1\n+from jose import jwt\n")
    assert "unused" not in extract(Change.from_text(used))["deps"]


def test_decrement_lines_inside_a_hunk_are_code_not_headers():
    """A removed `--attempts;` is `---attempts;` in the diff: inside a hunk it is code, and the lines after it keep
    their numbers (review fix, 20 Nov)."""
    text = diff("app/limit.js", "@@ -10,3 +10,1 @@\n---loginAttempts;\n-  verifyToken(t);\n x();\n")
    c = check_changes(Change.from_text(text))
    assert [(i["name"], i["line"]) for i in c["removed"]] == [("verifyToken", 11)]


def test_check_names_is_linear_on_backslashes_and_unclosed_quotes():
    """21 Nov: `(?:\\.|(?!\1).)*` backtracked exponentially (a changed line of rules/content.toml stalled the merge check
    for 10+ minutes; 20 backslash pairs after an open quote took 36 s)."""
    import time
    from change_intel.facts import _LONG_STRING, _check_names
    line = 'role = "' + "\\\\" * 5000 + "x"
    t = time.perf_counter()
    _check_names(line)
    assert time.perf_counter() - t < 1.0
    assert _LONG_STRING.sub("Q", 'a = "it\\"s" + b') == "a = Q + b"
    assert _check_names('if not user.is_admin: raise Forbidden("x" * 50)') == ["is_admin", "Forbidden"]


def _one_file(path: str, old: str | None = None) -> Change:
    a = old or path
    return Change.from_text(f"diff --git a/{a} b/{path}\n" + (f"rename from {a}\nrename to {path}\n" if old else "")
                            + f"--- a/{a}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n")


@pytest.mark.parametrize("path, policy", [
    (".change-intel/catalogue.toml", True), (".github/workflows/security.yml", True), (".gitlab-ci.yml", True),
    ("CODEOWNERS", True), (".github/CODEOWNERS", True), ("docs/CODEOWNERS", True),
    ("app/CODEOWNERS", False), ("src/codeowners/rules.py", False), (".github/dependabot.yml", False), ("README.md", False),
])
def test_policy_files_are_a_fact(path, policy):
    """Files that decide what the pipeline runs and who approves (CI security rule, not accuracy work)."""
    f = extract(_one_file(path))
    assert ("policy.changed" in f["flags"]) is policy
    assert (f["files"]["policy"] == [path]) is policy


def test_renaming_a_policy_file_away_counts():
    f = extract(_one_file("old/catalogue.toml", old=".change-intel/catalogue.toml"))
    assert "policy.changed" in f["flags"]
