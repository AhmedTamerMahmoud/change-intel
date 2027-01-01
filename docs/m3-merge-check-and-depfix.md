# M3: merge logic-bug check and dependency auto-fix (first versions, 18 Nov 2026)

Both are additive: they only add findings, tests or a suggested branch. Neither lowers a risk, removes a baseline
test, or merges anything. Everything read from a repo is untrusted data. Nothing here needs a model; the model is
optional and only used by `depfix` to propose a small code patch.

## 1. Merge logic-bug check

```bash
uv run change-intel merge-check --repo ../some-repo --a feature-auth --b feature-export \
    --test-cmd "pytest -q" --out merge.json --summary merge.md --fail-on high --text
```

Takes two branches, finds their merge base, builds the merge result in memory (`git merge-tree`, nothing is
checked out or written to a branch) and looks for what git cannot see. Exit code 3 when the worst finding reaches
`--fail-on`.

| Finding | Meaning |
|---|---|
| `removed_symbol_used` | A deletes or renames a function / class / export, B's *new* code uses it (critical when the name looks security-related) |
| `signature_mismatch` | A changes a Python function's or class constructor's parameters, B's new call fits the old signature but not the new one (compatible changes, e.g. a new default argument, and calls that were already wrong are not flagged). Methods are only matched to `obj.name(...)` calls. JS / TS (plan step 3.1): exported functions and arrow consts; required = parameters without a default, `?` or `...`; a call with too few arguments (`undefined` reaches the check) or too many (silently dropped) is flagged, `medium` (`high` for a security-named function); spread calls and `x.name(...)` are skipped |
| `control_gap` | A puts a control on >= 2 existing routes, B adds a route in the same area without it. The "auth moved to per-route decorators, other branch adds a route" case. Python: decorators. JS / TS (plan step 3.1, `merge_js.py`): Express / Hono / Koa-router middleware (`router.get("/x", requireAuth, h)`, arrays), Fastify hooks (`{ preHandler: [...] }`), NestJS method decorators and `@UseGuards(X)`, Next.js route handlers (`app/**/route.ts`, `pages/api/**`: wrappers such as `withAuth(...)` and security-named calls in the body such as `await auth()`). A control from `router.use(X)` before the route or from a class decorator counts. Exempt only: a control rolled out over write routes alone (CSRF) and a new read-only route (GET / HEAD / OPTIONS) |
| `duplicate_definition` | both add a function with the same name to one file; the later one silently wins |
| `syntax_error` | the merged file does not parse though each branch does |
| `emergent_risk` | the engine rates the combination higher, or in a new security area, than either branch alone |
| `tests_fail_after_merge` | with `--test-cmd`: fails on the merge result (run in a throw-away worktree). It is re-run on each branch to say whether each passes alone |

Output: verdict `ok | review | block` (`review` also for a textual conflict), `risk_level`, `human_review`, and `required_tests`
(`full_test_suite_on_merge_result` whenever there is a finding; added on top of the baseline).
Textual conflicts are reported as `clean_merge: false` with the file list (git blocks those already).

Coverage: deep checks for Python (ast); for JS/TS removed exports, route-control gaps and signature changes (a
masking scanner, no parser dependency); test files (`*.test.*`, `__tests__/`, `test/`) are skipped. The merge-result assessment and the test
run work for any language. Findings are evidence-based (file, line, text of both sides) and each one only comes
from something added by one branch that depends on something changed by the other.

Known limits: matching is by name, without types or dataflow. When the name is defined more than once in the repo
the finding is kept but downgraded to `medium` and says so. Python: only decorators count as "controls" (Flask / FastAPI
style `@app.route` / `@router.get` routes). JS / TS: a route needs a literal path and a handler (client calls such as
`axios.get(url, { params })` are not routes); scope is the file's folder, or the `app/api` / `pages/api` root for
Next.js; Next.js `middleware.ts` matchers, `app.route("/x").get(...)` chains and routers mounted from other files are
not followed. Django (plan step 26.4, `merge_django.py`): a view named in a `urls.py` is a route, and its controls are read from
decorators, mixins, `@method_decorator`, `permission_classes` and wrappers in `urls.py`. A view that extends the project's own
base class, checks the user in its body or opts out on purpose is never flagged; the present-state check does not read Django.
Until 20 Nov a control was ignored for a new route that shared no HTTP method with the protected ones;
that also hid a login check added to GET routes and a new DELETE route without it (M3 pairs MP02 / MP03). Now only the
write-only-control / read-only-route case is exempt. With `--model`, the merge-result assessment calls the model three
times (A, B, merged).

## 2. Dependency auto-fix

```bash
uv run change-intel depfix --repo ../some-repo --package jinja2 \
    --stage install="uv sync" --stage test="uv run pytest -q" --stage scan="uv run pip-audit" \
    --model qwen3:8b --out-dir out/
```

Supported manifests: `requirements*.txt`, `pyproject.toml`, `package.json` (lockfiles may change when `install`
regenerates them). Steps, in a throw-away worktree (your checkout is never touched):

1. find the package, read its current version;
2. versions to try: `--to` (repeatable), else the registry's releases that no OSV advisory for the current version
   still covers (full OSV range semantics: a version fixed for one advisory but still inside another's range is
   skipped), smallest upgrade first (same major, then the next majors). Pre-releases, yanked (PyPI) and deprecated
   (npm) releases and versions the manifest excludes with `!=` are never chosen. Only the package name and version
   are sent (public data). A failed lookup fails closed (`no_candidates`, use `--to`);
3. **baseline must be green**: `install` / `build` / `test` stages run before any change. If they already fail,
   it stops (`baseline_broken`): nobody could tell what the upgrade broke;
4. per version: bump the manifest, run the stages in order (`scan*` stages run only after the bump). If a stage
   fails and `--model` is set, the model sees the failing output and the files named in it (as `<untrusted>`)
   and may return one patch, at most `--max-repairs` times. **Whole-file mode (plan step 4.1):** when every file
   shown has at most `--whole-file-max-lines` lines (default 300; 0 = off), the model returns each changed file
   whole and the engine computes the diff itself, so a repair after an earlier repair cannot miss the file's current
   text. Only files that were shown may be replaced; a reply that leaves part of a file out (`... rest unchanged`,
   half the lines gone) gets one retry and is never applied. The computed diff goes through the same guard,
   `git apply --check` and import checks as a model diff. Larger files: the model writes a unified diff, as before.
   `mitigate` uses the same mode;
5. `verified` only when every stage passes, at least one is a `test*` stage, and the final diff passes the guard.
   Result: local branch `change-intel/depfix/<pkg>-<version>`, `depfix.patch`, `PR.md` (what was verified, risk of the
   patch from the engine, tests to run), `depfix.json`. **Nothing is pushed or merged.** Exit code 0 only when verified, 4 otherwise.

**Guard (`depfix.check_diff`, code, not prompt):** existing tests cannot be edited, deleted or renamed (new test
files are allowed); no skip / xfail / ignore / `nosec` / `nosemgrep` markers; CI workflows, `policy/`, `rules/`,
test-runner config (`pytest.ini`, `setup.cfg`, `jest.config.*`, ...) and scanner config / ignore files cannot
change; the manifest may only change the target package and only upward; no symlinks, no binary changes outside
lockfiles; source patches are capped at 200 changed lines (bigger = a human decides). It is applied to every model
patch and again to exactly what gets committed. Only the manifests, lockfiles and the guarded repair patch are
committed: other files the stages happen to change are left out and listed in the notes.

**Version specs** keep the author's style: `==1.0` -> `==1.1`; `>=1,<2` -> `>=1.5,<2`; an upper bound the new
version breaks becomes `<next major` (never unbounded where it was bounded); `~=1.4.2` -> `>=1.4.9,<1.5`. Line
endings (CRLF / LF) are kept. Same spirit as the main hard rule: it can add code, it can never weaken the safety net.

Known limits: the verification is only as good as the project's own tests (a project without tests gets
`no_tests_configured`); transitive-only vulnerabilities (package not in a manifest) are `not_found`; the OSV
rule takes the highest first-fixed version across advisories; install commands run in your environment, so use an
isolated one (`{worktree}` in a command is replaced by the checkout path).

## 3. Reachability (19 Nov 2026)

```bash
uv run change-intel reach --repo ../some-repo --package pyyaml [--model openrouter:z-ai/glm-4.7] [--model-adds-only] [--no-fix-commits] [--json] [--fail-on-reachable]
```

Read-only. Answers "does this project call the vulnerable part of the dependency?" for every OSV advisory that covers
the version in the manifest (only the package name and version are sent to OSV):

1. **Which APIs are vulnerable:** OSV's structured symbols when present (Go `imports[].symbols`, `affected_functions`),
   else the advisory's **fix commits** (plan step 3.3, `fixsym.py`, below), plus names in the advisory text (code
   spans, `name()`, snake_case / CamelCase words, "the X function"), plus the optional model, which sees the public
   advisory and the *names* of the package APIs the project uses (never its code) and may only pick names from that
   list (confidence >= 0.6).
2. **Where the project uses the package:** Python by AST (aliases, `from x import y`, attribute chains), JS / TS by
   its `import` / `require` lines and `alias.member` / direct calls. Test files are marked.
3. **Verdict per advisory**, worst first: `reachable` (file:line given), `unknown` (used, but nothing firm says which
   API is vulnerable: assume reachable), `test_only`, `imported_not_affected`, `not_imported`.

   Two proofs come before the name match (plan step 26.5), only when every file the fix changed is known: the changed code sits in
   modules that nothing the project imports loads (every import, module name in a string and computed import of the package
   counts as loading), or it is a Jinja filter that no template of the project uses. A template that uses such a filter is
   `reachable` at its own line, also in a Flask app that never imports `jinja2` itself. A template whose text is not in the
   repository (`from_string`, a dict or function loader) can use any filter, so it proves nothing. In files that import Express,
   calls on `req` / `res` count as uses. Limit: another dependency of the project may load the module by itself.

**Safety rule:** names guessed from the advisory text can prove `reachable`, never "safe". `imported_not_affected`
needs OSV's structured symbols, a complete fix-commit analysis, or the model's reading (not with `--model-adds-only`,
which CI always passes: there the model can only add, so it never clears a review); otherwise the answer is `unknown`.
(Without this rule, 5 of 11 reachable live cases were called "not affected".) The verdict only orders the work; CI
keeps scanning the dependency.

**Fix commits (plan step 3.3).** OSV almost never lists the vulnerable functions of a Python or npm package, but
nearly every advisory links the GitHub commit that fixed it. `reach` fetches each linked commit with its parent
(`git fetch --depth=2`, public code, cached in `~/.cache/change-intel/` or `$CHANGE_INTEL_CACHE`), finds the functions,
methods, classes and named statements the fix changed in the package's own source (Python by `ast`; JS / TS with the
merge check's masking scanner), then downloads the **version the project uses** from the registry (a py3 wheel, else
the sdist; the npm tarball) and walks its code backwards by name: everything that refers to a changed function,
transitively; a changed method marks its class; a module-level `Cls.register(...)` belongs to `Cls`; parameters and
locals shadow; a JS function holding >= 10 named functions (lodash's `runInContext`) is module scope; property
accesses with built-in names (`x.length`) and built-in globals are ignored; `obj.name = function` reaches `obj` (express's
`res.location` reaches `res`); JS files form a module graph (`require('./x')` / `import ... from './x'` refers to that
file's export, only the `package.json` main file's export is named after the package, and a JS module's own top-level
names are private to it unless exported). A project that calls the package itself as a function (`express()`) reaches
most of it through returned objects that a name match cannot see, so for it the fix analysis proves `reachable`,
never "not affected". The walk runs on the installed version
because callers change between releases (requests 2.25 calls `extract_zipped_paths` on every HTTPS request; the
release its fix was made on does not: walking the fix's parent called a `Session` user "not affected").
"Not affected" is allowed only when the analysis is **complete**: every linked commit fetched, the fix changes only
Python / JS source of the package (no C, Cython or other code), every changed line (compared in place; a deleted or moved
file keeps its old lines) sits in a named function, class or assignment, every changed function exists in the installed
version, and no changed private function is unreferenced
(it may be called through a registry or a string). Aliases (GHSA-x and PYSEC-y) share one analysis. The walk is by
name, so it over-approximates (the safe direction): PyYAML's `safe_load` calls `load`, which defaults to the fixed
`FullLoader`, so a `safe_load`-only project is `reachable` (no data-flow). `--no-fix-commits` skips all of this
(no GitHub or registry access).

Limits: no data-flow (a call counts whatever its arguments are); method calls on objects the package returns
(`env = Environment(); env.from_string(...)`) are not followed, only the constructor is seen; template files and
config are not read (a Jinja `|xmlattr` in a `.html` file is invisible: `unknown` at best); a package used only by
another dependency is `not_imported`. Exit code 3 with `--fail-on-reachable` when `reachable` or `unknown`.

**Dependencies of dependencies (plan step 3.4, `lockfiles.py`).** `reach --all` also reads the lockfiles:
`package-lock.json` / `npm-shrinkwrap.json` (v1-v3), `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v5-v9),
`poetry.lock`, `uv.lock`, `Pipfile.lock` (no extra library; a lockfile that does not parse is reported in the notes,
never guessed; lockfiles in test / fixture / example folders are skipped). A direct dependency takes its locked
(installed) version instead of the manifest range's floor; a dependency declared without a version (`dependencies =
["click"]`, also optional groups, `[dependency-groups]` and Poetry tables) is direct at its locked version. Every other
locked package is **transitive**, with `via`, the chain from a direct dependency (`express > body-parser > qs`; npm
copies are resolved like Node does, so a nested older copy shows its real parent). A transitive package is called by the
dependency that pulls it in, so "the project does not call it" is no evidence: anything but `reachable` (the project
calls the vulnerable API itself) is reported as `unknown`. Same review rule as before: a package this change added or
changed (compared by name and version against the base's lockfiles) with an advisory that is `reachable` or `unknown`
requires review. Past `--max-packages`, packages are still listed (as `unknown`, `not_analysed`), with what this change
touched analysed first, so the review rule never loses one. The nightly depfix skips transitive packages (it upgrades
what a manifest lists).

**Mirrors and offline mode (3 Dec 2026, roadmap item D3, `Plan step: none (packaging)`).** A client whose pipeline
cannot reach the public services points the dependency check (`reach`, and depfix / mitigate) elsewhere with
environment variables (`src/change_intel/sources.py`; pass them into the engine container with `docker run -e`):

| Variable | What | Default |
|---|---|---|
| `CHANGE_INTEL_OSV_URL` | an OSV-compatible API (`/v1/query`, `/v1/querybatch`) | `https://api.osv.dev` |
| `CHANGE_INTEL_PYPI_URL` | a mirror serving PyPI's JSON API (`/pypi/<name>/<version>/json`), e.g. an Artifactory / Nexus PyPI proxy | `https://pypi.org` |
| `CHANGE_INTEL_NPM_REGISTRY` | an npm registry (`/<name>/<version>`) | `https://registry.npmjs.org` |
| `CHANGE_INTEL_GITHUB_URL` | where advisories' fix commits are fetched with git | `https://github.com` |
| `CHANGE_INTEL_ADVISORY_PACK` | an offline advisory pack (folder): OSV questions are answered from it, nothing is sent | none |

The **offline advisory pack** (`src/change_intel/advisory_pack.py`) is OSV's own per-ecosystem export (`all.zip`) with
an index written at build time and a `manifest.json` holding the build time and every file's SHA-256:

```bash
uv run change-intel advisory-pack build --out pack/                  # on a connected machine; PyPI + npm, about 270 MB
uv run change-intel advisory-pack verify --pack pack/                # hashes + age
```

Loading checks every hash; a damaged pack, or a question for an ecosystem it does not hold, is an error, so `reach`
reports `lookup_failed` exactly as when the API cannot be reached (a manifest change then requires review). To ship a
pack, sign `manifest.json` (`cosign sign-blob`) and verify it before copying the folder in; the hashes cover the rest.
Each answer reuses `depfix.is_affected` (listed versions, ECOSYSTEM / SEMVER ranges), which counts a version it cannot
order as affected; withdrawn advisories are left out, as the API does. Checked on 3 Dec against the live API with a
fresh pack: 56 of 57 package versions (34 PyPI, 23 npm) gave the same advisory ids; the other was a pre-release pin
(`django 5.0rc1`), where the pack listed every Django advisory and the API none (the pack errs towards review). Lookups
took 0.19 s for all 57 (API 53.5 s). Fully offline (pack, and GitHub / PyPI / OSV addresses that do not answer), a PR
adding `PyYAML==5.3.1` with `yaml.load(..., Loader=yaml.FullLoader)` on request data: `reachable` at `app.py:7`,
review required, same as online (4 s). Without fix commits or package sources the walk relies on OSV's symbols and the
advisory text, which can prove `reachable`, never "not affected", so offline answers lean to `unknown`.

`reach --all` notes every source that is not the default (user name and password of a mirror address hidden) and the
pack's build time and age; these reach the PR comment through `ci/run_deps.py`. How old a pack may be before its
answers stop counting is **not** decided: it would change the review rule, so it needs an accuracy-plan step.

**In the client pipeline** (`ci/github/client-pipeline-example.yml`, job `change-intel-deps`; `change-intel init` writes
the same job). Set repository variables with the names above, or secrets when a mirror address carries a user name or
token (a secret wins over a variable of the same name); unset means the public service. They reach the engine
container by name (`docker run -e NAME`), never on the command line, and only this job sees them.
`CHANGE_INTEL_ADVISORY_PACK` is an absolute folder on a self-hosted runner, mounted read-only at the same path; a
pack that is set but missing or has no `manifest.json` fails the job, and so the gate, rather than falling back to
the internet. Refresh it on a connected machine with `advisory-pack build`, check it with `advisory-pack verify`, then
copy it in. The image must be one whose engine has the pack (v0.2.4 or later).

**A ready-made pack, refreshed weekly** (`.github/workflows/advisory-pack.yml`, 4 Dec 2026, `Plan step: none
(packaging)`). Every Monday the workflow builds the pack with the engine of that commit, checks it (hashes, and known
answers: PyYAML 5.3.1 and lodash 4.17.15 have advisories, an unknown package has none) and publishes it as an image
that holds only `/pack` (`FROM scratch`: no shell, no code), signed with cosign (keyless) by that workflow on `main`:
`ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack:<YYYYMMDD>` and `:latest`. Pull requests that touch the pack
code build and check it without publishing. On the client's side, `ci/pull_advisory_pack.py` (standard library;
docker and cosign on the machine, or a registry mirror of the image) refreshes the runner's folder:

```bash
python3 ci/pull_advisory_pack.py --dest /srv/change-intel/advisory-pack \n  --engine-image ghcr.io/ahmedtamermahmoud/change-intel@sha256:...    # the image the pipeline pins
```

It verifies the signature on the pulled digest before copying anything out, checks every file with the pinned engine
(`advisory-pack verify`), refuses a pack built before the one in place (a stale or replayed `latest`;
`--allow-older` overrides) and swaps the folder in with two renames, so the dependency job never reads a half-written
pack. Run it on a schedule (cron, or a scheduled workflow on the same self-hosted runner). An air-gapped site runs it
on a connected machine and copies the folder in, or mirrors the image into its own registry (`--image`).

## 4. Call-site mitigation (19 Nov 2026)

```bash
uv run change-intel mitigate --repo ../some-repo --package pyyaml --model openrouter:z-ai/glm-4.7 \
    --stage install="..." --stage test="pytest -q" --stage exploit="python tests/poc.py" --out-dir out/
```

For when depfix cannot help (no safe release, or none installs / passes). **A mitigation, not a fix:** the dependency
stays vulnerable and the CI scan keeps reporting it. In a throw-away worktree:

1. reachability picks the `reachable` advisories and their call sites (nothing reachable: `nothing_to_mitigate`;
   only `unknown`: `no_sites`; no model is asked in either case);
2. the baseline stages must pass; `scan*` stages are skipped (they would fail by design); `exploit*` / `poc*` stages
   (a proof-of-concept that exits 0 when the attack fails) run only after the patch;
3. the model sees the advisory, the vulnerable APIs and the files that call them (as `<untrusted>`) and returns one
   diff; the depfix guard applies, plus: no manifest or lockfile change, no dropped import still in use; a wrong path
   (`form.js` for `src/form.js`) is corrected when exactly one file matches; a diff that does not apply gets one retry;
4. every stage runs; a failure goes back to the model (`--max-repairs`, default 2);
5. the result is checked without trusting the model: `mitigated` when the vulnerable calls are gone, or when every API
   the advisory itself names is gone, the remaining (model-flagged) call was changed and an exploit stage shows the
   attack blocked; otherwise `guarded` (call still there: a person judges). Human review always.

Output: local branch `change-intel/mitigate/<package>`, `mitigate.patch`, `PR.md` ("Mitigation (not a fix)"),
`mitigate.json`. Exit 0 for mitigated / guarded, 4 otherwise. Give an exploit stage whenever you can: in the live suite
a model replaced `_.zipObjectDeep` with hand-written code that had the same prototype-pollution hole; the call was
gone, only the exploit stage caught it.

## Tests

`tests/engine/test_merge_check.py` (20), `tests/engine/test_depfix.py` (42), `tests/engine/test_proc.py` (3),
part of `uv run pytest`. Commands given to `--test-cmd` / `--stage` are split the same way on Linux and Windows
(quote paths with spaces). Live PyPI / npm release lookups were checked on 18 Nov; the OSV advisory API was not
reachable from the sandbox used, so its parsing is tested on recorded-format data only. Not measured on real
history yet. Suggested next: pairs of real branches / revert-pairs from open-source projects
as a benchmark, and a CI template that runs `merge-check` on pull requests.
