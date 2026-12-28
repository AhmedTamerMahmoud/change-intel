"""Change facts: what a change touched, read deterministically from the diff (no model).

    facts = extract(change)
    facts["flags"]    sorted list of strings used by test triggers in policy/tests.toml, e.g.
                      "deps.changed", "deps.added", "dockerfile", "iac", "ci.github_actions", "lang:python",
                      "routes", "templates"
    facts["reasons"]  flag -> short human-readable detail ("PyPI pyjwt 2.10.1 added")
    facts["languages"], facts["deps"] {"added", "upgraded", "downgraded", "changed", "removed", "lockfiles"},
    facts["files"]    {"dockerfiles", "compose", "iac", "ci", "openapi", "manifests", "policy"}

Dependencies are compared per manifest from the diff alone: the old side is the context + removed lines,
the new side is the context + added lines, so unchanged lines cancel out. This needs no checkout and
works the same on a stored patch, in CI and in the benchmark. Lock files are only flagged (not parsed).
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import PurePosixPath

from .change import Change, FilePatch

FLAG_DOCS = {
    "deps.changed": "dependency manifest or lock file changed",
    "deps.added": "a new direct dependency was added",
    "deps.upgraded": "a dependency version went up",
    "deps.downgraded": "a dependency version went down",
    "deps.removed": "a dependency was removed",
    "deps.lockfile": "a lock file changed",
    "dockerfile": "a Dockerfile / Containerfile changed",
    "dockerfile.base_image": "a FROM line (base image) changed",
    "compose": "a docker compose file changed",
    "iac": "infrastructure as code changed (any kind)",
    "iac.terraform": "Terraform changed",
    "iac.kubernetes": "Kubernetes manifests changed",
    "iac.helm": "a Helm chart changed",
    "ci": "a CI/CD pipeline definition changed (any kind)",
    "ci.github_actions": "a GitHub Actions workflow or action changed",
    "ci.gitlab": "GitLab CI changed",
    "openapi": "an OpenAPI / Swagger definition changed",
    "routes": "an HTTP route / endpoint was added, removed or changed",
    "templates": "template markup with expressions, raw output, scripts or forms changed",
    "checks.access": "a name of an access check (auth, permission, role, owner, session, ...) changed on code lines",
    "checks.path_guard": "a file-path guard changed on code lines (allowed / blocked paths, safe path check, `..` segments)",
    "policy.changed": "the pipeline's own policy changed: change-intel's catalogue / config, a CI workflow or CODEOWNERS",
}

# Files that decide what the security pipeline runs and who must approve (the client pipeline requires a human review
# when one changes, whatever the risk: ci/decide.py). Matched on the lower-cased path.
POLICY_PREFIXES = (".change-intel/", ".github/workflows/", ".gitlab/ci/", ".circleci/")
POLICY_NAMES = {".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml"}
CODEOWNERS_PATHS = {"codeowners", ".github/codeowners", "docs/codeowners", ".gitlab/codeowners"}   # where hosts read it


def is_policy_file(path: str) -> bool:
    low = path.lower().removeprefix("./")
    return low.startswith(POLICY_PREFIXES) or PurePosixPath(low).name in POLICY_NAMES or low in CODEOWNERS_PATHS

LANGUAGES = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy",
    ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".swift": "swift",
    ".html": "html", ".jinja": "html", ".j2": "html", ".ejs": "html", ".hbs": "html", ".vue": "javascript",
    ".sql": "sql", ".sh": "shell", ".bash": "shell", ".ps1": "powershell",
}

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "poetry.lock", "pipfile.lock", "uv.lock", "pdm.lock", "go.sum", "gemfile.lock", "cargo.lock",
    "composer.lock", "gradle.lockfile", "packages.lock.json", "mix.lock", "pubspec.lock",
}

DOCKERFILE = ("Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile", "Containerfile", "Containerfile.*")
COMPOSE = ("docker-compose*.yml", "docker-compose*.yaml", "compose.yml", "compose.yaml", "compose.*.yml",
           "compose.*.yaml")
OPENAPI = ("openapi*.yml", "openapi*.yaml", "openapi*.json", "swagger*.yml", "swagger*.yaml", "swagger*.json")

# Route definitions, matched on added/removed lines only (context lines do not count). One pattern per
# framework family; each needs a path string or a framework-specific decorator, so `cache.get(key)` or
# `dict.get("a")` is not a route.
_HTTP = r"(?:get|post|put|patch|delete|head|options|all|any|route)"
ROUTE_PATTERNS = {
    ".py": [
        rf"@\s*\w+(?:\.\w+)*\.(?:{_HTTP}|api_route|websocket)\s*\(",       # Flask / FastAPI / Quart / Sanic
        r"\.add_url_rule\s*\(",                                               # Flask
        r"\.add_(?:route|get|post|put|patch|delete)\s*\(",                   # aiohttp
    ],
    ".js": [
        rf"\b\w+\.{_HTTP}\s*\(\s*['\"`]/",                                    # Express / Koa / Fastify / Hono
        r"\b\w+\.use\s*\(\s*['\"`]/",                                         # Express mounted routers
        r"@(?:Get|Post|Put|Patch|Delete|All|Controller)\s*\(",                # NestJS
        r"\.route\s*\(\s*\{",                                                 # Fastify route objects
    ],
    ".java": [
        r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b",                   # Spring MVC
        r"@Path\s*\(",                                                        # JAX-RS
        r"\.(?:requestMatchers|antMatchers|mvcMatchers)\s*\(",               # Spring Security route rules
    ],
    ".go": [
        r"\.(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Any|Group|Get|Post|Put|Patch|Delete)\s*\(\s*\"/",
    ],
    ".php": [r"\bRoute::\w+\s*\(", r"#\[Route\s*\(", r"@Route\s*\("],     # Laravel / Symfony
    ".rb": [r"^\s*(?:get|post|put|patch|delete|match|resources?|namespace|root)\b\s*[('\":]"],
    ".cs": [r"\[(?:Http(?:Get|Post|Put|Patch|Delete)|Route)\b",
            r"\.Map(?:Get|Post|Put|Patch|Delete|Methods)?\s*\(\s*\"/"],                 # ASP.NET minimal APIs
}
DJANGO_URLS = re.compile(r"\b(?:path|re_path|url)\s*\(\s*r?['\"]")  # only in urls.py
for _alias, _base in ((".ts", ".js"), (".mjs", ".js"), (".cjs", ".js"), (".jsx", ".js"), (".tsx", ".js"),
                      (".kt", ".java")):
    ROUTE_PATTERNS[_alias] = ROUTE_PATTERNS[_base]
ROUTE_RES = {ext: re.compile("|".join(f"(?:{p})" for p in pats)) for ext, pats in ROUTE_PATTERNS.items()}
RUBY_ROUTES_FILE = "routes.rb"  # Rails: the DSL patterns above are only meaningful in config/routes.rb

TEMPLATE_EXTS = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".mustache", ".njk",
                 ".pug", ".erb", ".twig", ".cshtml", ".razor", ".jsp", ".vue", ".svelte", ".liquid"}
# A template line matters for DAST when it renders data, outputs raw HTML, runs script or takes input; a change
# to plain text or static markup (a title, a heading) does not.
TEMPLATE_RISKY = re.compile(
    r"\{\{|\{%|\{#|<%|\$\{|@\(|@Html\.|\|\s*(?:safe|raw)\b|\bv-html\b|\{@html\b|dangerouslySetInnerHTML|innerHTML"
    r"|<\s*(?:script|form|input|textarea|select|iframe|object|embed)\b|\son[a-z]+\s*=|javascript:"
    r"|\b(?:href|src|action|formaction)\s*=\s*[\"']?\s*(?:\{|<%|\$\{|@)",
    re.I,
)
_TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|e2e|fixtures?|testdata|docs?|examples?)/"
                        r"|(?:^|/)test_[^/]*\.py$|_test\.(?:py|go)$|\.(?:test|spec)\.[jt]sx?$|Tests?\.(?:java|kt|cs)$",
                        re.I)

ECOSYSTEM_NAMES = {"PYPI": "PyPI", "NPM": "npm", "GO": "Go", "MAVEN": "Maven", "CARGO": "crates.io",
                   "RUBYGEMS": "RubyGems", "PACKAGIST": "Packagist"}


# =========================================================================== dependency parsers
# Each parser takes the lines of one side (without the +/-/space prefix) and returns {name: version}.
# Versions are kept as written ("" when the line has none).

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(===?|~=|>=|<=|!=|>|<)\s*([^\s;,#]+))?")
_PEP508_STR = re.compile(r"""^\s*["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([<>=!~]=?\s*[^"';,]+)?[^"']*["']\s*,?\s*$""")
_TOML_DEP = re.compile(r"""^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=\s*(?:["']([^"']*)["']|\{(.*)\})\s*$""")
_TOML_VER = re.compile(r"""version\s*=\s*["']([^"']*)["']""")
_TOML_META = {
    "name", "version", "description", "readme", "python", "requires-python", "license", "authors",
    "maintainers", "keywords", "classifiers", "homepage", "repository", "documentation", "packages",
    "include", "exclude", "edition", "rust-version", "build", "publish", "workspace", "resolver",
    "build-backend", "requires", "dynamic", "urls", "scripts", "entry-points", "default-run",
    "line-length", "target-version", "select", "ignore", "testpaths", "addopts", "minversion", "source",
    "branch", "omit", "strict", "profile", "path", "url", "file", "text", "email", "content-type",
}
_JSON_DEP = re.compile(r"""^\s*"([^"]+)"\s*:\s*"([^"]*)"\s*,?\s*$""")
_JSON_SECTION = re.compile(r"""^\s*"([A-Za-z-]+)"\s*:\s*\{\s*$""")
_JSON_DEP_SECTIONS = {"dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
                      "bundledDependencies", "require", "require-dev", "overrides", "resolutions"}
_JSON_META = {"name", "version", "description", "main", "module", "types", "typings", "license", "author",
              "homepage", "private", "type", "packageManager", "browser", "bin", "repository", "bugs",
              "funding", "engines", "scripts", "workspaces", "files", "keywords", "minimum-stability"}
_VERSIONISH = re.compile(r"^(?:[\^~<>=*]|v?\d|latest$|next$|workspace:|npm:|file:|link:|git|github:|https?:|\*$|x$)")
_GO_REQ = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9.\-_~]+\.[A-Za-z]{2,}(?:/[^\s]+)?)\s+(v[0-9][^\s]*)")
_GRADLE = re.compile(r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|"""
                     r"""annotationProcessor|kapt|classpath|compile)\s*\(?\s*["']([^:"']+):([^:"']+):([^"']+)["']""")
_GEM = re.compile(r"""^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?""")
_XML_TAG = re.compile(r"<(groupId|artifactId|version)>\s*([^<]+?)\s*</\1>")


def _requirements(lines):
    out = {}
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith(("#", "-", "git+", "http:", "https:", "file:")):
            continue
        m = _REQ.match(s)
        if m:
            out[m.group(1).lower()] = m.group(3) or ""
    return out


def _pyproject(lines):
    out = {}
    for ln in lines:
        m = _PEP508_STR.match(ln)
        if m:
            out[m.group(1).lower()] = (m.group(2) or "").replace(" ", "")
            continue
        m = _TOML_DEP.match(ln)
        if m and m.group(1).lower() not in _TOML_META and not ln.lstrip().startswith("["):
            ver = m.group(2) if m.group(2) is not None else (_TOML_VER.search(m.group(3) or "") or [None, ""])[1]
            out[m.group(1).lower()] = ver or ""
    return out


def _cargo(lines):
    out = {}
    for ln in lines:
        m = _TOML_DEP.match(ln)
        if m and m.group(1).lower() not in _TOML_META:
            ver = m.group(2) if m.group(2) is not None else (_TOML_VER.search(m.group(3) or "") or [None, ""])[1]
            out[m.group(1)] = ver or ""
    return out


def _package_json(lines):
    out = {}
    section = None  # None = unknown (hunk started mid-file), "" = known non-dependency section
    depth = 0
    for ln in lines:
        m = _JSON_SECTION.match(ln)
        if m:
            section, depth = m.group(1), 1
            continue
        if section is not None and depth:
            depth += ln.count("{") - ln.count("}")
            if depth <= 0:
                section, depth = "", 0
                continue
        m = _JSON_DEP.match(ln)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        if section in _JSON_DEP_SECTIONS:
            out[name] = ver
        elif section is None and name not in _JSON_META and _VERSIONISH.match(ver):
            out[name] = ver  # section header outside the hunk: accept version-like values only
    return out


def _go_mod(lines):
    out = {}
    for ln in lines:
        s = ln.strip()
        if s.startswith(("module ", "go ", "toolchain ", "replace ", "exclude ", "retract ", "//")):
            continue
        m = _GO_REQ.match(s)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _pom(lines):
    out = {}
    group = artifact = None
    for ln in lines:
        if "<dependency>" in ln or "<plugin>" in ln or "<parent>" in ln:
            group = artifact = None
        for tag, val in _XML_TAG.findall(ln):
            if tag == "groupId":
                group = val
            elif tag == "artifactId":
                artifact = val
            elif tag == "version" and artifact:
                out[f"{group}:{artifact}" if group else artifact] = val
        if "</dependency>" in ln and artifact:
            out.setdefault(f"{group}:{artifact}" if group else artifact, "")
            group = artifact = None
    return out


def _gradle(lines):
    out = {}
    for ln in lines:
        for g, a, v in _GRADLE.findall(ln):
            out[f"{g}:{a}"] = v
    return out


def _gemfile(lines):
    out = {}
    for ln in lines:
        m = _GEM.match(ln)
        if m:
            out[m.group(1)] = m.group(2) or ""
    return out


def manifest_kind(path: str) -> tuple[str, object] | None:
    """(ecosystem, parser) for a dependency manifest path, else None."""
    name = PurePosixPath(path).name.lower()
    if (name.startswith("requirements") and name.endswith((".txt", ".in"))) or \
            (PurePosixPath(path).parent.name.lower() == "requirements" and name.endswith((".txt", ".in"))) or \
            name in ("constraints.txt", "requirements.pip"):
        return "PYPI", _requirements
    if name == "pyproject.toml" or name == "pipfile":
        return "PYPI", _pyproject
    if name == "package.json":
        return "NPM", _package_json
    if name == "composer.json":
        return "PACKAGIST", _package_json
    if name == "go.mod":
        return "GO", _go_mod
    if name == "pom.xml":
        return "MAVEN", _pom
    if name in ("build.gradle", "build.gradle.kts"):
        return "MAVEN", _gradle
    if name == "gemfile":
        return "RUBYGEMS", _gemfile
    if name == "cargo.toml":
        return "CARGO", _cargo
    return None


def _sides(f: FilePatch) -> tuple[list[str], list[str]]:
    """(old side, new side) of the hunks: context lines appear on both sides."""
    old, new = [], []
    in_hunk = False
    for ln in f.text.split("\n"):
        if ln.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk or ln.startswith(("\\", "diff --git")):
            continue
        tag, body = ln[:1], ln[1:]
        if tag == "-":
            old.append(body)
        elif tag == "+":
            new.append(body)
        elif tag == " " or ln == "":
            old.append(body)
            new.append(body)
    return old, new


def _vkey(v: str) -> tuple | None:
    nums = re.findall(r"\d+", v.split("+")[0])
    return tuple(int(n) for n in nums[:4]) if nums else None


def dependency_changes(f: FilePatch) -> list[dict]:
    kind = manifest_kind(f.path)
    if kind is None:
        return []
    eco, parse = kind
    old_lines, new_lines = _sides(f)
    if f.status == "added":
        old_lines = []
    if f.status == "deleted":
        new_lines = []
    old, new = parse(old_lines), parse(new_lines)
    out = []
    for name in sorted(set(old) | set(new)):
        o, n = old.get(name), new.get(name)
        if o == n:
            continue
        item = {"ecosystem": eco, "name": name, "file": f.path}
        if o is None:
            out.append({**item, "change": "added", "version": n})
        elif n is None:
            out.append({**item, "change": "removed", "version": o})
        else:
            ko, kn = _vkey(o), _vkey(n)
            change = "changed" if ko is None or kn is None or ko == kn else ("upgraded" if kn > ko else "downgraded")
            out.append({**item, "change": change, "version": n, "from": o})
    return out


# =========================================================================== facts

def _match(path: str, patterns) -> bool:
    name = PurePosixPath(path).name
    return any(fnmatch.fnmatchcase(name, p) or fnmatch.fnmatchcase(name.lower(), p.lower()) for p in patterns)


def _is_k8s(change: Change, f: FilePatch) -> bool:
    if not f.path.lower().endswith((".yml", ".yaml")) or f.new_path is None:
        return False
    text = change.new_side(f)
    return bool(re.search(r"^apiVersion:\s*\S+", text, re.M) and re.search(r"^kind:\s*\S+", text, re.M))


def _in_helm_chart(change: Change, f: FilePatch) -> bool:
    parts = f.path.split("/")
    if "templates" not in parts[:-1] or not f.path.lower().endswith((".yaml", ".yml", ".tpl")):
        return False
    root = "/".join(parts[:parts.index("templates")])
    chart = f"{root}/Chart.yaml" if root else "Chart.yaml"
    return change.file(chart) is not None or change.read_head(chart) is not None


def _changed_lines(f: FilePatch) -> list[str]:
    """Added and removed lines of one file, without the +/- prefix."""
    return [ln[1:] for ln in _diff_lines(f.text) if ln[:1] in ("+", "-")]


def _route_lines(f: FilePatch) -> list[str]:
    """Changed lines of a source file that define an HTTP route (test, docs and example files excluded)."""
    low = f.path.lower()
    ext = PurePosixPath(low).suffix
    rx = ROUTE_RES.get(ext)
    if rx is None or _TEST_PATH.search(f.path):
        return []
    name = PurePosixPath(low).name
    if ext == ".rb" and name != RUBY_ROUTES_FILE:
        return []
    django = name == "urls.py"
    return [ln.strip() for ln in _changed_lines(f)
            if (rx.search(ln) or (django and DJANGO_URLS.search(ln))) and not ln.lstrip().startswith(("#", "//", "*"))]


def _template_lines(f: FilePatch) -> list[str]:
    """Changed lines of a template that render data, output raw HTML, run script or take input."""
    if PurePosixPath(f.path.lower()).suffix not in TEMPLATE_EXTS or _TEST_PATH.search(f.path):
        return []
    return [ln.strip() for ln in _changed_lines(f) if TEMPLATE_RISKY.search(ln)]


# ---------------------------------------------------------------- direction of a change (plan step 2.3)
# Names that usually belong to a security check (compared lower-case with "_" removed). A name counts as
# "removed" when the old side of a file has more of it than the new side, and "added" the other way round, so
# a moved or reformatted check cancels out. This only tells the model where to look: it never sets risk. A
# removed name is a good hint that a check went away; an added one is not always a new check (a trust-all
# TLS manager or a reflected CORS origin also add such names).
CHECK_NAME = re.compile(
    r"auth|permission|permit|role|admin|owner|userid|currentuser|csrf|xsrf|ratelimit|limiter|verif|validat|"
    r"sanitiz|escape|checktoken|loginrequired|issafe|safejoin|normpath|realpath|regenerate|proto|forbidden|"
    r"denied|unauthori|samesite|httponly|trust|allowlist|blocklist|whitelist|blacklist|allowed|blocked|"
    r"signature|encrypt|origin")
# The subset of check names that are about WHO may do what (plan step 2.2): when one of them is only on the old or
# only on the new side, the change edits an access decision, so the two-user access test runs whatever the
# model says. Kept narrow on purpose: allow / deny / block lists are also used for CORS, hosts and input.
ACCESS_NAME = re.compile(r"auth(?!or(?!i[sz]))|permission|permit|role|admin|owner|acl$|^acl|access|forbid|unauthori|"
                         r"login")   # authorize / isAuthorized / PreAuthorize count; author / authorship do not
# A file-path guard: an allow / block list of paths, a "path is safe / inside the root" check, or a test for
# `..` / `.` segments (regex `\.{1,2}` / `\.\.`, encoded `%2e`). It decides which files a caller may reach, so a
# change to it is an access-control change (plan step 2.2). Same names as the content rule `path-guard-changed`.
PATH_GUARD = re.compile(
    r"""(?i)\b\w*(?:safe|valid\w*|allow\w*|block\w*|deny|denied|forbidden|travers\w*|contain\w*)_?(?:file_?)?paths?\w*\s*\("""
    r"""|\b\w*paths?_?(?:is_?)?(?:safe|valid\w*|allowed|blocked|denied|forbidden|inside|within)\w*\s*\("""
    r"""|\b(?:blocked|allowed|denied|forbidden)_?paths?\b|\bsafe_join\(|\bsecure_filename\("""
    r"""|\\\.\{1,2\}|\\\.\\\.|dot_?segments?|%2e""")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_STATUS = re.compile(r"\b40[13]\b")
# a backslash is either an escape (\\.) or excluded from the plain-character branch ([^\\]): with `.` there, a line of
# backslashes and an unclosed quote backtracked exponentially (20 pairs: 36 s; demo rehearsal 21 Nov, rules/content.toml)
_LONG_STRING = re.compile(r"""(["'`])(?:\\.|(?!\1)[^\\])*\1""")
_NOT_CODE_PATH = re.compile(r"(?:^|/)(?:i18n|locales?|translations?)/|\.(?:md|rst|txt|json|ya?ml|lock|po|csv)$", re.I)
_NOT_CODE_LINE = re.compile(r"""^\s*(?:#|//|/\*|\*|<!--|import\b|from\s+\S+\s+import\b|using\b|package\b)|=\s*require\(""")
_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)")


def _check_names(line: str, pattern: re.Pattern = CHECK_NAME) -> list[str]:
    code = _LONG_STRING.sub(lambda m: m.group(0) if len(m.group(0)) < 40 else '""', line)
    names = [w for w in _IDENT.findall(code) if pattern.search(w.lower().replace("_", ""))]
    return names + (_STATUS.findall(code) if pattern is CHECK_NAME else [])


def _diff_lines(text: str):
    """The lines of one file's diff from its first hunk on: `---x` / `+++x` inside a hunk is code (a removed
    `--attempts;`), only before the first `@@` is it a header."""
    seen_hunk = False
    for ln in text.split("\n"):
        if ln.startswith("@@"):
            seen_hunk = True
        if seen_hunk:
            yield ln


def check_changes(change: Change, limit: int = 8, pattern: re.Pattern = CHECK_NAME) -> dict:
    """Check-like names on the changed lines of code files (tests, docs, config text and imports skipped):
    {"removed": [...], "added": [...]}, each item {"file", "line", "name", "text"}, plus the counts.
    `pattern` picks the names (default: check names; the access-test trigger scans with ACCESS_NAME)."""
    old: dict[tuple[str, str], int] = {}
    new: dict[tuple[str, str], int] = {}
    where: dict[tuple[str, str, str], tuple[int, str, str]] = {}
    for f in change.files:
        if _TEST_PATH.search(f.path) or _NOT_CODE_PATH.search(f.path) or re.search(r"(?:^|/)test_[^/]*$|[._-](?:test|spec)\.\w+$", f.path):
            continue
        o = n = 0
        for ln in _diff_lines(f.text):
            m = _HUNK.match(ln)
            if m:
                o, n = int(m[1]), int(m[2])
                continue
            if ln.startswith("\\"):
                continue
            tag, body = ln[:1], ln[1:]
            if tag in "+-" and tag and not _NOT_CODE_LINE.search(body):
                side, at = (old, o) if tag == "-" else (new, n)
                for name in _check_names(body, pattern):
                    k = (f.path, name.lower())
                    side[k] = side.get(k, 0) + 1
                    where.setdefault((tag, *k), (at, " ".join(body.split())[:120], name))
            if tag == "-":
                o += 1
            elif tag == "+":
                n += 1
            else:
                o += 1
                n += 1

    def items(a: dict, b: dict, tag: str) -> tuple[list[dict], int]:
        diff = {k: a[k] - b.get(k, 0) for k in a if a[k] > b.get(k, 0)}
        out = [{"file": k[0], "line": where[(tag, *k)][0], "name": where[(tag, *k)][2], "text": where[(tag, *k)][1]}
               for k in sorted(diff, key=lambda k: where[(tag, *k)][0])]
        return out[:limit], sum(diff.values())

    removed, nr = items(old, new, "-")
    added, na = items(new, old, "+")
    return {"removed": removed, "added": added, "removed_count": nr, "added_count": na}


def path_guard_lines(change: Change, limit: int = 3) -> list[str]:
    """Changed code lines (removed or added; tests, docs, comments and imports skipped) of a file-path guard."""
    out = []
    for f in change.files:
        if _TEST_PATH.search(f.path) or _NOT_CODE_PATH.search(f.path) or re.search(r"(?:^|/)test_[^/]*$|[._-](?:test|spec)\.\w+$", f.path):
            continue
        for ln in _diff_lines(f.text):
            if ln[:1] not in ("+", "-"):
                continue
            body = ln[1:]
            if not _NOT_CODE_LINE.search(body) and PATH_GUARD.search(body):
                out.append(f"{f.path}: {' '.join(body.split())[:80]}")
                if len(out) >= limit:
                    return out
    return out


def _import_names(package: str) -> set[str]:
    """Names a package is likely imported by: the package name and its common spellings
    (PyJWT -> jwt, python-jose -> jose, @scope/pkg -> pkg, node-cron -> node-cron / cron)."""
    n = package.lower().strip()
    base = n.rsplit("/", 1)[-1]
    out = {n, base}
    for pre in ("python-", "py-", "node-", "django-", "flask-"):
        if base.startswith(pre) and len(base) > len(pre) + 1:
            out.add(base[len(pre):])
    if base.startswith("py") and len(base) > 4:
        out.add(base[2:])
    out |= {x.replace("-", "_") for x in out} | {x.replace("-", "") for x in out}
    return {x for x in out if len(x) >= 3}


def unused_new_dependencies(change: Change, added: list[dict]) -> list[str]:
    """New direct dependencies that no changed code line (outside manifests and lockfiles) names.
    A hint for the model only (unexplained new third-party code); the diff may not show every user."""
    if not added:
        return []
    code = []
    for f in change.files:
        name = f.path.rsplit("/", 1)[-1]
        if manifest_kind(f.path) or name in LOCKFILES:
            continue
        code += [ln[1:].lower() for ln in _diff_lines(f.text) if ln[:1] == "+"]
    text = "\n".join(code)
    out = []
    for d in added:
        names = _import_names(str(d.get("name", "")))
        if names and not any(re.search(r"(?<![\w-])" + re.escape(x) + r"(?![\w-])", text) for x in names):
            out.append(str(d["name"]))
    return out


def extract(change: Change) -> dict:
    checks = check_changes(change)
    flags: set[str] = set()
    reasons: dict[str, list[str]] = {}
    files = {"dockerfiles": [], "compose": [], "iac": [], "ci": [], "openapi": [], "manifests": [], "policy": []}
    deps = {"added": [], "upgraded": [], "downgraded": [], "changed": [], "removed": [], "lockfiles": []}
    languages: set[str] = set()

    def flag(name: str, why: str) -> None:
        flags.add(name)
        lst = reasons.setdefault(name, [])
        if why not in lst and len(lst) < 5:
            lst.append(why)

    for f in change.files:
        path = f.path
        low = path.lower()
        name = PurePosixPath(low).name
        ext = PurePosixPath(low).suffix
        alive = f.new_path is not None

        if alive and ext in LANGUAGES:
            lang = LANGUAGES[ext]
            languages.add(lang)
            flag(f"lang:{lang}", path)

        if name in LOCKFILES:
            deps["lockfiles"].append(path)
            flag("deps.lockfile", path)
            flag("deps.changed", f"{path} changed")
        if manifest_kind(path):
            files["manifests"].append(path)
            for d in dependency_changes(f):
                deps[d["change"]].append(d)
                eco = ECOSYSTEM_NAMES.get(d["ecosystem"], d["ecosystem"])
                ver = f" {d['from']} -> {d['version']}" if d.get("from") else (f" {d['version']}" if d["version"] else "")
                flag(f"deps.{d['change']}" if d["change"] != "changed" else "deps.upgraded",
                     f"{eco} {d['name']}{ver} {d['change']} ({d['file']})")
                flag("deps.changed", f"{eco} {d['name']} {d['change']}")

        if alive and _match(path, DOCKERFILE):
            files["dockerfiles"].append(path)
            flag("dockerfile", path)
            if any(ln[1:].strip().upper().startswith("FROM ") for ln in _diff_lines(f.text) if ln[:1] in ("+", "-")):
                flag("dockerfile.base_image", f"FROM line changed in {path}")
        if alive and _match(path, COMPOSE):
            files["compose"].append(path)
            flag("compose", path)

        if low.endswith((".tf", ".tfvars", ".tf.json", ".hcl")):
            files["iac"].append(path)
            flag("iac.terraform", path)
            flag("iac", path)
        elif name == "chart.yaml" or _in_helm_chart(change, f):
            files["iac"].append(path)
            flag("iac.helm", path)
            flag("iac", path)
        elif _is_k8s(change, f) and not low.startswith(".github/"):
            files["iac"].append(path)
            flag("iac.kubernetes", path)
            flag("iac", path)

        if low.startswith(".github/workflows/") and low.endswith((".yml", ".yaml")) or \
                (low.startswith(".github/actions/") and name in ("action.yml", "action.yaml")):
            files["ci"].append(path)
            flag("ci.github_actions", path)
            flag("ci", path)
        elif name == ".gitlab-ci.yml" or low.startswith(".gitlab/ci/"):
            files["ci"].append(path)
            flag("ci.gitlab", path)
            flag("ci", path)
        elif name in ("jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml") or low.startswith(".circleci/"):
            files["ci"].append(path)
            flag("ci", path)

        for p in {path, f.old_path or path}:              # a rename away from a policy path counts too
            if p and is_policy_file(p) and path not in files["policy"]:
                files["policy"].append(path)
                flag("policy.changed", path)

        if alive and _match(path, OPENAPI):
            files["openapi"].append(path)
            flag("openapi", path)

        routes = _route_lines(f)
        if routes:
            flag("routes", f"{path}: {routes[0][:80]}")
        tmpl = _template_lines(f)
        if tmpl:
            flag("templates", f"{path}: {tmpl[0][:80]}")

    # every name is scanned with ACCESS_NAME (requireLogin, hasAccess, checkAcl are not "check names" for the model)
    access = check_changes(change, limit=1000, pattern=ACCESS_NAME)
    for item in access["removed"] + access["added"]:
        if ACCESS_NAME.search(item["name"].lower().replace("_", "")):
            flag("checks.access", f"{item['name']} ({item['file']}:{item['line']})")
    for line in path_guard_lines(change):
        flag("checks.path_guard", line)

    unused = unused_new_dependencies(change, deps["added"])
    if unused:
        deps["unused"] = unused

    return {
        "flags": sorted(flags),
        "reasons": {k: "; ".join(v) for k, v in sorted(reasons.items())},
        "languages": sorted(languages),
        "deps": deps,
        "files": files,
        "checks": checks,
    }


def summary(facts: dict, limit: int = 6) -> str:
    """One short line per interesting fact, for the model prompt and the PR comment."""
    lines = []
    if facts.get("languages"):
        lines.append("languages: " + ", ".join(facts["languages"]))
    for key in ("added", "upgraded", "downgraded", "changed", "removed"):
        items = facts.get("deps", {}).get(key) or []
        if items:
            shown = ", ".join((f"{d['name']} {d['from']} -> {d['version']}" if d.get("from")
                               else f"{d['name']} {d.get('version') or ''}").strip() for d in items[:limit])
            more = f" (+{len(items) - limit} more)" if len(items) > limit else ""
            lines.append(f"dependencies {key}: {shown}{more}")
    for f in ("deps.lockfile", "dockerfile", "dockerfile.base_image", "compose", "iac", "ci", "openapi", "routes",
              "templates"):
        if f in facts.get("flags", []):
            lines.append(f"{FLAG_DOCS[f]}: {facts['reasons'].get(f, '')}"[:200])
    unused = facts.get("deps", {}).get("unused") or []
    if unused:
        lines.append("new dependencies that no changed code line uses (unexplained new third-party code): "
                     + ", ".join(unused[:limit]))
    checks = facts.get("checks") or {}
    for side, label in (("removed", "check-like names only the OLD code has (- lines)"),
                        ("added", "check-like names only the NEW code has (+ lines)")):
        items = checks.get(side) or []
        if items:
            shown = "; ".join(f"{i['name']} ({i['file']}:{i['line']})" for i in items[:limit])
            more = checks.get(f"{side}_count", len(items)) - min(len(items), limit)
            lines.append((f"{label}: {shown}" + (f" (+{more} more)" if more > 0 else ""))[:400])
    return "\n".join(lines)
