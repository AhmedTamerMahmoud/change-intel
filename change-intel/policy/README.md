# Test catalogue (`policy/tests.toml`)

The catalogue is the **only** list of security tests the pipeline can run. The engine
(workstream A) picks from it, CI (workstream C, `ci/`) runs from it, and the benchmark
(workstream B) labels `required_tests` with its ids.

## The rule

```
final tests = baseline                                   (always, cannot be removed)
            ∪ catalogue tests whose categories intersect the assessed categories
              and whose min_risk <= the assessed risk     (policy, deterministic)
            ∪ tests the model suggested that exist here   (unknown ids are dropped)
```

The rule is applied twice: by the engine when it writes `assessment.json`, and again by CI
(`ci/ci_common.select_tests`) when it builds the matrix. So a test the engine forgot is still
run, a risk below the deterministic floor is raised back, categories found by deterministic
signals always count, and a made-up test id never reaches a runner. **The AI can only add tests
or raise risk.**

Baseline (every change): `sast_semgrep` (Semgrep default rules, new findings only),
`sca_trivy` (known-vulnerable dependencies, HIGH/CRITICAL), `secrets_gitleaks` (secrets in the
change's commits). In CI the baseline runs in its own job that does not depend on the assessment
at all, and `ci/guard_check.py` fails the pipeline if any baseline test is missing from the
assessment, the matrix or the results.

## Tests

<!-- catalogue-table:start -->
| Test | Tool | Triggered by | Min risk | Needs | Typical runtime |
|---|---|---|---|---|---|
| `sast_semgrep` | semgrep | **baseline: always** | — | git history | 1-4 min |
| `sca_trivy` | trivy | **baseline: always** | — | — | 30 s - 2 min (vulnerability DB download included) |
| `secrets_gitleaks` | gitleaks | **baseline: always** | — | git history | 5-30 s |
| `authz_two_user_tests` | two-user harness | authorization, authentication; facts: `checks.access`, `checks.path_guard` | low | running app | 10-60 s plus app start |
| `authn_session_tests` | two-user harness | authentication | medium | running app | 10-30 s plus app start |
| `sast_semgrep_deep` | semgrep | input_handling, data_access, crypto_secrets, authentication, security_config | low | git history | 2-8 min |
| `dast_zap_baseline` | zap | security_config, input_handling, logging_errors, data_access; facts: `routes`, `templates`, `openapi` | low | running app | 2-5 min plus app start |
| `dast_zap_full` | zap | input_handling | high | running app | 10-30 min plus app start |
| `dast_zap_api` | zap | facts only: `openapi`, `routes` | low | running app | 2-10 min plus app start (grows with the number of endpoints) |
| `secrets_gitleaks_history` | gitleaks | crypto_secrets | medium | git history | 10 s - 3 min (grows with history) |
| `sast_semgrep_crypto` | semgrep | crypto_secrets | low | git history | 1-4 min |
| `sca_osv_scanner` | osv-scanner | dependencies; facts: `deps.changed` | low | — | 20 s - 2 min |
| `sca_trivy_all` | trivy | dependencies; facts: `deps.added`, `deps.downgraded` | medium | — | 30 s - 2 min |
| `sca_new_packages` | deps.dev + npm registry | facts only: `deps.added`, `deps.upgraded`, `deps.downgraded` | medium | git history | 5-30 s (one API call per package) |
| `sast_lang_python` | semgrep | facts only: `lang:python` | low | git history | 1-4 min |
| `sast_lang_javascript` | semgrep | facts only: `lang:javascript`, `lang:typescript` | low | git history | 1-5 min |
| `sast_lang_java` | semgrep | facts only: `lang:java`, `lang:kotlin` | low | git history | 1-5 min |
| `sast_lang_go` | semgrep | facts only: `lang:go` | low | git history | 1-3 min |
| `sast_lang_php` | semgrep | facts only: `lang:php` | low | git history | 1-3 min |
| `sast_bandit` | bandit | facts only: `lang:python` | low | git history | under 1 min |
| `iac_checkov` | checkov | infrastructure_iac; facts: `iac` | low | — | 1-5 min |
| `iac_trivy_config` | trivy | infrastructure_iac, containers; facts: `iac`, `dockerfile` | low | — | 20 s - 2 min |
| `iac_kube_linter` | kube-linter | facts only: `iac.kubernetes`, `iac.helm` | low | — | under 20 s |
| `container_trivy_hadolint` | hadolint | containers; facts: `dockerfile` | low | — | under 10 s |
| `container_trivy_image` | docker+trivy | containers; facts: `dockerfile`, `deps.changed` | medium | git history | 2-10 min (image build dominates) |
| `ci_actionlint_zizmor` | actionlint+zizmor | ci_cd_pipeline; facts: `ci.github_actions` | low | — | under 20 s |
| `sast_semgrep_framework` | semgrep | security_config | low | git history | 1-3 min |
| `sast_semgrep_logging` | semgrep | logging_errors | low | git history | under 1 min |

Coverage by category (added tests, lowest trigger first):

| Category | Tests |
|---|---|
| `authentication` | `authz_two_user_tests` (low+), `sast_semgrep_deep` (low+), `authn_session_tests` (medium+) |
| `authorization` | `authz_two_user_tests` (low+) |
| `data_access` | `sast_semgrep_deep` (low+), `dast_zap_baseline` (low+) |
| `input_handling` | `sast_semgrep_deep` (low+), `dast_zap_baseline` (low+), `dast_zap_full` (high+) |
| `crypto_secrets` | `sast_semgrep_deep` (low+), `sast_semgrep_crypto` (low+), `secrets_gitleaks_history` (medium+) |
| `dependencies` | `sca_osv_scanner` (low+), `sca_trivy_all` (medium+) |
| `infrastructure_iac` | `iac_checkov` (low+), `iac_trivy_config` (low+) |
| `containers` | `iac_trivy_config` (low+), `container_trivy_hadolint` (low+), `container_trivy_image` (medium+) |
| `ci_cd_pipeline` | `ci_actionlint_zizmor` (low+) |
| `security_config` | `sast_semgrep_deep` (low+), `dast_zap_baseline` (low+), `sast_semgrep_framework` (low+) |
| `logging_errors` | `dast_zap_baseline` (low+), `sast_semgrep_logging` (low+) |
<!-- catalogue-table:end -->

The table is generated: `python ci/catalogue_doc.py --write` (a test fails if it is stale).

How the choices were made:

* **Per-language SAST (phase 2) is trigger-only.** `sast_lang_python|javascript|java|go|php` and
  `sast_bandit` have `categories = []`, so they never come from a category or the risk level, only from
  the `lang:<x>` change facts (a changed `.py`, `.ts`, `.go`, ... file). Category-matched new tests
  broke the demo, matrix and gate fixtures earlier, and a language fact is the more exact signal anyway.
  Each Semgrep test runs registry packs with `--baseline-commit {base}` (new findings only);
  `sast_bandit` runs through `ci/sast/changed_scan.py` (changed files, findings on added lines only).
  Packs (all resolve on the registry, checked 15 Nov 2026): Python `p/python p/flask p/django`;
  JS/TS `p/javascript p/typescript p/nodejsscan p/react p/expressjs`; Java/Kotlin `p/java p/findsecbugs
  p/kotlin`; Go `p/golang p/gosec`; PHP `p/php`. Each has a planted-line self-test in `ci/selftest/`.
  Deferred: `gosec` (the Semgrep pack `p/gosec` covers its main rules), `njsscan` and
  `eslint-plugin-security` (`p/nodejsscan` and `p/javascript` cover them), SpotBugs + FindSecBugs (needs a
  build; `p/findsecbugs` covers the source patterns; a build-based run fits the nightly or high-risk job).

* **Containers and IaC (phase 3).** `container_trivy_image` has `scope = "changed"`: it builds only the
  Dockerfiles whose build context (the Dockerfile's folder) the change touched, from `git diff
  base...head` like the engine; if git cannot tell, it builds every Dockerfile (fail closed), and if no
  build context changed it is `not_applicable`. A Dockerfile at the repository root has the whole repository
  as its context, so it is built on every trigger. `iac_kube_linter` (kube-linter default checks, Kubernetes
  and Helm) is trigger-only like the language tests: `iac.kubernetes` / `iac.helm`, never a category, so a
  Terraform-only change does not run it. The binary is pinned by the SHA-256 in its release's Sigstore
  bundle. Each container and IaC test has a self-test in `ci/selftest/` (planted rule on the head commit,
  absent on the base). Deferred: scoping Checkov and Trivy config to the changed files (Kubernetes and Helm
  checks need neighbouring files), kubescape (heavier, overlaps kube-linter and Checkov).

* **DAST variants (phase 4).** The passive ZAP baseline is also triggered by the `routes` fact (an HTTP route
  was added, removed or changed: Flask/FastAPI/aiohttp, Django `urls.py`, Express/Koa/Fastify/NestJS, Spring
  and JAX-RS, Go muxes, Laravel/Symfony, Rails `routes.rb`, ASP.NET; test, docs and example files and comments
  excluded), the `templates` fact (changed template lines that render data, output raw HTML, run script or take
  input; a text-only edit does not count) and `openapi`. `dast_zap_api` (trigger-only: `openapi`, `routes`)
  runs `zap-api-scan.py` once per OpenAPI / Swagger file in the repository (`each`; the file is copied into the
  ZAP container's work folder and passed as `{spec}`). With no API definition it is `not_applicable`, decided
  before the app is started, so a route change in a repository without one does not block the gate. With a
  definition but no app configured it is `skipped`, which fails the gate unless `allow-skipped` (fail closed,
  as for every app test). The active `dast_zap_full` keeps no trigger: it still runs only at `high` risk.

* **Cheap and precise first.** Each category gets a fast static test at `low` (seconds to a few
  minutes). Slower tests that need a running app or an image build start at `medium`; the ZAP
  *full* (active) scan only at `high`, and only against the app started inside the job.
  One exception: the ZAP *baseline* is passive (spider + header/cookie/CORS/error checks, no
  attacks), so it starts at `low` for `input_handling`, `security_config` and `logging_errors`.
* **Tuned on the benchmark's dev split** (`benchmark/`, never the holdout). The labels showed CORS,
  CSRF, XSS and path changes that the rules rate `low` but that still need the ZAP baseline, and
  secret-key, JWT, TLS-verification and password-hash changes that need the deep Semgrep rulesets
  (`p/security-audit` covers them), so `sast_semgrep_deep` is also triggered by `crypto_secrets`,
  `authentication` and `security_config`. Rules-only dev test recall went from 46.8% to 58.7% for
  0.33 more added tests per case (0 more on benign changes); the rest of the misses are changes
  the rules do not detect or put in another category, which the catalogue cannot fix.
* **Two databases for dependencies.** Trivy (baseline, HIGH/CRITICAL, fixable) plus OSV-Scanner
  and a full Trivy run (all severities, unfixed, licenses) when dependencies changed.
* **Access control needs a behavioural test.** Scanners rarely catch a removed `@login_required`
  or owner check, so `authz_two_user_tests` logs in as two users and checks that user B and an
  anonymous client cannot read, change or delete user A's objects (`ci/authz/README.md`).
* **Own Semgrep rules where the registry is thin**: `semgrep/logging-errors.yml` (secrets in log
  calls, exception text or tracebacks returned to clients, silenced security exceptions) and
  `semgrep/security-config.yml` (CORS wildcard with credentials, cookie flags off, CSRF off, TLS
  verification off, debug on). Each rule file has a test file next to it
  (`semgrep --test --metrics off policy/semgrep`).
* **Ids kept stable.** The ids from the engine's seed catalogue and the SPEC examples are kept
  (`container_trivy_hadolint` now runs hadolint; Trivy's Dockerfile checks run in
  `iac_trivy_config`, which `containers` also triggers).

## Fields

| Field | Meaning |
|---|---|
| `tool` | tool(s) used, informational |
| `categories` | SPEC categories that trigger the test; `[]` for baseline tests |
| `min_risk` | lowest assessed risk that triggers it (`none` < `low` < `medium` < `high` < `critical`) |
| `triggers` | change facts that add the test whatever the risk (`deps.added`, `deps.changed`, `dockerfile`, `iac`, `ci.github_actions`, `lang:python`, ...; full list in `src/change_intel/facts.py` `FLAG_DOCS`). Deterministic like the baseline: the model cannot remove a triggered test |
| `description` | purpose in one line; the engine shows it to the model |
| `runner` | `cmd`, `each` (per matching file), `image` (build each Dockerfile, then scan), `zap` (with `each`: one scan per matching API definition), `authz` |
| `scope` | `image` runner only: `"changed"` builds just the Dockerfiles whose build context the change touched (needs `needs_history`); every Dockerfile when git cannot tell |
| `commands` | argv lists, run without a shell from the target checkout |
| placeholders | `{target}` `{reports}` `{engine}` `{policy}` `{base}` `{head}` `{file}` `{image}` `{app_url}` `{spec}` (zap runner with `each`: the copied API definition) `{n}` |
| `applies_to` / `each` | globs; no match = `not_applicable` (passes) |
| `findings_exit` | exit codes that mean "found something"; any other non-zero code = error |
| `needs` | tools from `ci/tools.lock.toml` (pinned versions, SHA-256 checked) |
| `needs_app`, `needs_history` | the job starts the app / fetches full git history |
| `timeout_minutes`, `expected_runtime`, `docs` | limits and documentation |

## Changing the catalogue

1. Edit `tests.toml`. New tools go in `ci/tools.lock.toml` with an exact version and SHA-256.
2. `python ci/catalogue_doc.py --write` to refresh the table above.
3. `uv run --no-project --with pytest --with pyyaml python -m pytest ci/tests demo/tests`
   (checks every category is covered, every placeholder is known, every tool is pinned,
   the baseline is intact, and the file still parses the way the engine reads it).
4. Never remove a baseline test or give one categories: the guard and the tests will fail.
   Changing the baseline is a SPEC change (agree with the team first).
