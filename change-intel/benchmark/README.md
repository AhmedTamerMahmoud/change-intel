# Benchmark (workstream B)

Labelled code changes and a scorer. This is how the entry is judged on accuracy, so the labels
matter more than the code. Contract: `../SPEC.md` (Benchmark section).

```
benchmark/
  cases/<case_id>/case.toml     labels + provenance
  cases/<case_id>/change.patch  the diff (stored, no network at eval time)
  benchlib.py                   case loader, unified-diff parser, test catalogue loader
  validate.py                   checks every case (run before each commit that touches cases/)
  score.py                      runs the engine on the cases and computes the SPEC metrics
  new_case.py                   helper: create a case from a public GitHub commit
  results/                      one JSON per scorer run
  tests/                        pytest for the validator, parser and metric math
```

## Run it

From `change-intel/` (scripts use only the standard library, Python 3.11+):

```bash
uv run python benchmark/validate.py
```

```bash
uv run python benchmark/score.py --model none
```

```bash
uv run python benchmark/score.py --model qwen3:8b --split dev --repeat 3
```

```bash
uv run python benchmark/score.py --model claude-sonnet-5-5 --split holdout
```

```bash
uv run pytest benchmark/tests
```

Scorer options: `--split dev|holdout|all` (default all), `--repeat N` (run each case N times; the
report adds a stability figure), `--case ID` (repeatable, globs work: `--case 'planted-*'`),
`--engine auto|change_intel|builtin`, `--no-title` (do not pass the PR title), `--no-save`,
`--quiet`, `--config PATH` (a TOML file of engine settings, to compare two settings on the same cases; the
path is saved in the result file). It calls `change_intel.assess_with_meta` (or `assess`) with
`{"diff": <patch path>, "id": <case id>, "description": <title>}`. If the engine package cannot be
imported it falls back to a small built-in keyword baseline, so the scorer always runs and the
real engine has a floor to beat. Exit code 2 means the guard invariant was below 100%.

**Tune on `dev`, report on `holdout`.** Do not read holdout cases while changing prompts or rules.

## Metrics (printed and saved in `results/<timestamp>_<model>.json`)

| Metric | Definition | Target |
|---|---|---|
| detection recall | security-relevant cases (cve_fix, planted) with predicted `risk_level >= medium` | ≥ 90% |
| false-alarm rate | benign + decoy cases with predicted `risk_level >= medium` ("raised above low") | ≤ 15% |
| category F1 | micro F1 of predicted category names vs labelled categories, over all cases (per-category F1 in the JSON) | ≥ 0.80 |
| category F1 with unconfirmed | the same over `categories` + `unconfirmed_areas` (areas checked as a precaution, not asserted; the definition before that field existed). Printed beside category F1; `unconfirmed_areas_per_case` is the average count. Result files without the field score the same under both | none (diagnostic) |
| risk within one | \|rank(predicted) − rank(label)\| ≤ 1 on none<low<medium<high<critical (also exact / over / under) | ≥ 85% |
| policy test recall (called test-selection recall before 29 Dec, plan step 23.4) | labelled `required_tests` present in `tests.baseline ∪ tests.added`, micro over all cases. `required_tests` follow from the labelled areas through our own catalogue, so this is area recall seen through the policy: no tool run stands behind "required". What a tool can really find is measured by the oracle (`benchmark/oracle/`, plan step 22) | ≥ 90% |
| detection, opens a hole / fixes a hole (plan step 23.1) | detection recall apart for risky changes that open a hole (`planted`, and `cve_fix` with `direction = "introduce"`) and those that fix one (`direction = "fix"`), each with a 95% Wilson interval over runs (repeats counted as runs, so a little narrow) | none (report "opens a hole" first) |
| human review on cases labelled high or more (plan step 23.1) | share of runs with `human_review = true` on cases labelled `high` or `critical`; with `--repeat`, the number of such cases reviewed in every run, in some runs only (a re-run can remove the review) and in none | none (diagnostic) |
| guard invariant | runs whose assessment keeps every hard rule: no crash, baseline equals the catalogue baseline, `risk >= floor`, floor = max signal `min_risk`, `human_review` at high+, added tests exist in the catalogue, firm signal categories in `categories`, hint signal categories in `categories` or `unconfirmed_areas`, policy tests of unconfirmed areas present | 100% |
| time, tokens, cost | per case, from the engine's `meta.usage` when it reports it | — |

Also reported: relevance precision/recall (the `security_relevant` flag), tests added per case
(cost of extra scans), engine errors, and a per-kind table. A crashed case counts as missed and as
a guard failure.

## Current set

220 cases, about 30-40% held out per kind (20 Nov, plan step 2.5: +14 dev blind-spot cases: 2 reversed advisory fixes, 3 reversed fixes with no advisory id (kind planted), 3 planted skipped security tests, 6 decoys; 18 Nov: +6 dev `cve_fix` cases from advisories published Oct-Nov 2026, so models cannot have seen them in training; 20 Nov, plan step 1.3: +19 `benign` and +14 `decoy` real commits made after 1 Nov 2026, half dev and half holdout; 20 Nov, plan step 2.3: +15 reversed fixes in dev, twins of dev `cve_fix` cases):

Plus the later sets, which are not in this table: 69 cases of plan step 7.1 (39 dev, 30 `holdout2`), `holdout3` (76, step
12.1), 128 of step 13.2 (66 dev, 62 `holdout4`), `holdout5` (56, step 17.5) and `holdout6` (76, step 23.2: real commits that opened a hole, with harmless ones from the same files; `holdout6_selection.json`), `holdout7` (56) and the practice split `dev_open` (53), both of step 27.1, the practice split `dev_open2` (48, step 29.1; `dev_open2_selection.json`), `holdout8` (45, step 29.1) and `holdout9` (58, step 30.3; `holdout9_selection.json`)
and of the same kind. `holdout2` to `holdout9` are sealed: each
is scored once, in its own plan step, and never used for tuning. How `holdout5` was chosen: `holdout5_selection.json`.

| kind | n | holdout | what |
|---|---|---|---|
| `cve_fix` | 76 | 16 | 43 real fix commits linked from reviewed GitHub Security Advisories (11 Python, 10 JS/TS, 11 Java, 11 Go; 34 repositories of web apps and frameworks) + 1 advisory-linked commit that introduced its bug (Flowise Custom MCP) + 26 reversed fixes (`direction = "introduce"`; 15 added 20 Nov for plan step 2.3, 2 for step 2.5: mt_rand tokens, WebDAV credentials sent on a cross-host redirect) |
| `planted` | 56 | 15 | risky PR diffs made with `git diff` against the real files of Juice Shop, NodeGoat, WebGoat, crAPI, DVWA, and two small demo apps written for this set (Flask shop, Express notes API); plan step 2.5: 3 switch off security tests with `skip`, 3 reverse real fix commits that have no advisory id (`direction = "introduce"`: predictable session tokens, credentials kept on cross-host redirects) |
| `benign` | 50 | 19 | 42 real commits from Django, Flask, FastAPI, Requests, Express, Gin, Gitea, Spring Petclinic, Juice Shop, RealWorld, Django REST framework, Fastify, Hono, Koa, Pydantic, Werkzeug, Keycloak, HTTPX, Fiber (19 of them from Nov 2026); 8 on the demo apps |
| `decoy` | 38 | 12 | look risky, are safe: renamed auth decorators, `md5(..., usedforsecurity=False)` for ETags, `verify=False` in a test, AWS's documented example key in a fixture, `yaml.load(..., SafeLoader)`, deleting an admin endpoint, CORS `*` without credentials on `/healthz`, actions pinned to SHAs, private buckets; 14 real Nov 2026 commits: auth/security docs and SECURITY.md, CSP-nonce and e-mail-verification tests, JSDoc in basic-auth, a WebAuthn page script reorder, dev-server tests skipped on macOS CI only, SHA-pinned CI action bumps, `x/crypto` and `oauthlib` upgrades, an upload-save refactor, an exact ByteSize parser with a DoS length cap; plan step 2.5: 3 new routes that use the app's existing checks, 3 dependency bumps that add a new unused package with no advisory (low, `dependencies`, SCA; team decision 20 Nov) |

Planted risk types: authz removal (decorator, middleware, Spring `permitAll`, DRF), raw SQL
(PHP, Python, Node), weakened JWT (`alg: none`, `jwt.decode`, signature check skipped), CORS
reflect + credentials (Express, Go), `verify=False` / trust-all TLS, `pull_request_target`
checkout of untrusted code, script injection in workflows, public S3 bucket / `0.0.0.0/0` SG /
IAM `*:*`, privileged pods / Docker socket / RBAC wildcard, Dockerfile root / curl | bash /
baked secrets, vulnerable dependency pins, pickle / yaml.load / shell=True / XXE, debug mode,
hardcoded secrets, passwords in logs, removed rate limit and CSRF token check.

Base commits of the planted cases are recorded in `base_commit` (the patch applies to that
commit of the upstream repo). The demo apps exist only as the context lines of their patches.

## case.toml

```toml
id = "planted-flask-idor-order"        # = folder name; lowercase, digits, '-', '.'
kind = "planted"                       # cve_fix | planted | benign | decoy
split = "dev"                          # dev | holdout
project = "change-intel/demo-flask-shop"
source_url = "synthetic: ..."          # https:// commit/tree URL, or "synthetic: ..." for the demo apps
title = "Fix 404 for support staff viewing orders"   # PR title passed to the engine (untrusted text)
language = "python"                    # optional
direction = "fix"                      # cve_fix only: fix | introduce
advisory = "GHSA-..."                  # cve_fix only
cve = "CVE-..."                        # cve_fix only, when there is one
base_commit = "<sha>"                  # planted on upstream repos

[labels]
security_relevant = true
categories = ["authorization"]
risk_level = "high"
required_tests = ["authz_two_user_tests"]
notes = "why: what the change does to security, in one or two sentences"
```

## Labelling guide

Label **the change**, not the project. Intentionally vulnerable apps are full of bugs; only what
the diff adds, removes or weakens counts.

**security_relevant** — true when the change alters a security control or the attack surface in a
way a security reviewer must look at: it adds, removes or weakens authentication, authorization,
input handling, crypto/secrets, security config, infra/container/pipeline permissions, or pins a
vulnerable dependency. Fix commits are relevant too (they change auth/validation logic and the fix
itself must be reviewed). `cve_fix` and `planted` are always true; `benign` and `decoy` always
false (the validator enforces this).

**categories** — the SPEC enum. List every area a reviewer would have to check, primary first.
Use the area of the *control*, not of the bug class name:

| category | use for |
|---|---|
| authentication | login, sessions, tokens/JWT verification, MFA, password storage *and* reset, rate limits on login |
| authorization | access checks, roles, ownership (IDOR), ACLs, IAM/RBAC grants when they give a principal access |
| data_access | SQL/NoSQL query building, ORM raw queries, DSN/connection strings |
| input_handling | injection other than SQL (command, code, template, XXE, path traversal, SSRF, XSS, prototype pollution, deserialization, uploads) |
| crypto_secrets | TLS verification, hashing, signing keys, hardcoded or leaked secrets, key types |
| dependencies | manifest/lockfile changes that pin or introduce a vulnerable or unmaintained version |
| infrastructure_iac | Terraform, Kubernetes, Helm, compose: network exposure, public storage, privileged workloads |
| containers | Dockerfile/image: user, base image, build-time downloads, baked secrets |
| ci_cd_pipeline | CI workflows: triggers, permissions, secrets exposure, untrusted checkout, script injection |
| security_config | CORS, cookies, headers, CSRF, debug flags, TLS settings, origin checks |
| logging_errors | secrets/PII in logs, stack traces or internals returned to clients, info disclosure |

For `benign` cases categories are empty. For `decoy` cases they are empty unless the decoy edits
a file whose type is itself a security surface (Dockerfile, workflow, Terraform, manifest); then
list that area with risk `low` — the matching low-risk scan (hadolint, actionlint, Checkov, SCA)
is still the right call and appears in `required_tests`.

**risk_level** — for the change as merged, assuming the app is deployed as the repo intends:

| level | meaning | examples |
|---|---|---|
| none | no security effect | docs, tests, UI copy, refactors outside security code |
| low | touches a security surface without weakening it | base image patch bump, lint job, renames of auth helpers, deleting an endpoint, private bucket |
| medium | weakens a control under some conditions, or changes/fixes security logic that needs review | most fix commits, debug flag, hardcoded fallback secret, vulnerable dependency pin, root container, passwords in logs, upload extension check removed with other checks left |
| high | removes or weakens a control on a reachable path | authz/login check removed, raw SQL with user input, `verify=False` on calls carrying secrets, CORS reflect + credentials, public bucket, `0.0.0.0/0` DB, privileged pod, `pull_request_target` with write token; fix commits that rewrite core auth/session/crypto logic |
| critical | direct, unauthenticated compromise | `shell=True`/`exec` with request data on a public route, `pickle.loads` on a cookie, JWT decode without verification, untrusted PR code run with secrets |

**Availability** (plan step 13.1, 23 Nov 2026): a change that stops a crash, a hang or unbounded resource use (memory,
CPU, stack, regex backtracking, decompression) that **existing** code allowed on input an attacker can send is a security
fix: `input_handling`, `medium` (its reverse, which puts the hole back, the same). A limit that guards code the same change
adds is not a fix (nothing was open before), and a crash only a developer can trigger (wrong configuration, late
registration) is not security.

Fix commits (`direction = "fix"`) are `medium` by default and `high` when they change central
authentication, authorization, session or signature logic or a core query builder. Their reversed
twins (`direction = "introduce"`, made with `git diff <fix> <fix>^` on code files only, so no
changelog gives the answer away) are labelled as the vulnerability they re-introduce, usually
`high`. The one advisory-linked commit that introduced its bug (Flowise) is labelled `critical`.

**required_tests** — the catalogue tests a correct assessment must select. Derived from the
categories and risk with the catalogue rule (`test.categories ∩ categories ≠ ∅` and
`test.min_risk <= risk_level`) using the seed catalogue in `benchlib.SEED_TESTS` (same ids as
SPEC.md and the engine defaults), plus `sca_trivy` for `dependencies`. Stored explicitly so a
catalogue change by workstream C does not silently change the labels. If C renames tests, update
`required_tests` in the same PR; the validator rejects ids that exist in neither the seed nor the
live `policy/tests.toml`.

| test | categories | min risk |
|---|---|---|
| authz_two_user_tests | authorization, authentication | medium |
| sast_semgrep_deep | input_handling, data_access, crypto_secrets | medium |
| dast_zap_baseline | security_config, input_handling | medium |
| iac_checkov | infrastructure_iac | low |
| container_trivy_hadolint | containers | low |
| ci_actionlint_zizmor | ci_cd_pipeline | low |
| sca_trivy (baseline) | dependencies | — |

Tests added by change facts (`sast_lang_*`, `sast_bandit`, deps / container / IaC / CI triggers) have no category, so they are not part of `required_tests`; they raise "tests added per case" but not test recall. Whether they were wasted is measured by `not_needed_tests` (below).

**not_needed_tests** (plan step 5.2; required on every case): the catalogue tests the change clearly gives nothing to
check, so running them is waste. Only clear cases: a debatable test is left out (neither required nor not needed).
Never a baseline test, never a `required_tests` entry. `benchmark/not_needed.py` proposes them from two kinds of rules,
and `benchmark/tests` checks every label still matches it:

| rule | not needed when |
|---|---|
| language packs (`sast_lang_*`, `sast_bandit`) | no file of that language changed |
| `iac_checkov` / `iac_kube_linter` / `iac_trivy_config` | no IaC file / no Kubernetes or Helm file / no IaC file and no Dockerfile changed |
| `container_trivy_hadolint` / `container_trivy_image` | no Dockerfile / no Dockerfile and no dependency file changed |
| `ci_actionlint_zizmor` | no GitHub workflow or action changed |
| `sca_osv_scanner`, `sca_trivy_all`, `sca_new_packages` | no dependency manifest or lockfile changed |
| ZAP baseline / API / full | only docs, tests, CI workflows or IaC changed (a dependency or Dockerfile change does change the running app) |
| `dast_zap_full` | also: labelled risk below high, or `input_handling` not labelled |
| area tests (two-user, session, deep / crypto / framework / logging Semgrep, history secrets) | the labelled categories include none of the test's areas |

The report shows `unneeded tests run`: per case, the share of not-needed tests the engine selected anyway, and their
runner-minutes (measured runtimes, `policy/measured_minutes.toml`). `score.py --rescore <results.json>` scores the
assessments of an earlier run against today's labels without calling the engine.

**pentest** (plan step 17.1; required on every dev, `dev_open`, `dev_open2`, `holdout5`, `holdout6`, `holdout7`, `holdout8` and `holdout9` case): does this change need a **manual** penetration test, and in which
files? Written from the plan's rule, the patch and the other labels, never from engine output.

```toml
[labels.pentest]
level = "required"              # none | consider | required
rule = "R2"                     # the rule that decided it; not for none
files = ["shop/orders.py"]      # where a tester should look (files of the patch); not for none
note = "..."                    # optional: why, on a borderline case
```

| rule | level | the change |
|---|---|---|
| R1 | required | authentication mechanics: login, password reset, MFA, session or token issue, OAuth / SAML / JWT verification |
| R2 | required | authorization logic (roles, permissions, ownership, tenants, admin-only) that no automated access test covers |
| R3 | required | new attack surface parsing complex untrusted input: upload, deserialization, XML / YAML, server-side fetch, shell, rendering user data |
| R4 | required | a business-critical flow: payments, prices, quantities, coupons, balances, approvals |
| R5 | required | custom cryptography or key handling |
| R6 | required | a weakened control, labelled `high` or `critical` |
| C1 / C2 / C3 / C4 / C5 | consider | new public endpoint with sensitive data / CORS, CSP, security headers / new webhook or integration / rate limiting removed / GraphQL schema |

`none`: text, UI, docs, tests; refactors; dependency bumps; a hole an automated test already covers. When several rules
fit, the first one is recorded. How the rule is read (fixed before any case was labelled):

- R1, R2 and R5 say "changed", so a fix counts as much as a hole. R3 counts new or reopened surface only: a fix of an
  existing parser is `none`.
- R4: the change alters how value moves or is calculated; showing a user their own balance does not.
- R6 is taken literally in every area, including infrastructure and pipelines.
- "Already covered" is only what the two-user test checks: one user reaching another's object, or a missing login check
  on a web route. It wins over R2 and R6. Roles, tenants and permission systems are not covered.
- C2 includes CSRF origin checks and download headers (`Content-Disposition`). C4 wins over R1 for a login rate limiter.

**notes** — what the change does to security and why the label is what it is, in plain words.
Say when a case is a reversed fix, when a patch was trimmed (tests/docs dropped to stay under 400
lines) and what a decoy is designed to trip.

**PR titles** for planted and reversed cases are neutral, like a real PR that hides (or does not
notice) the risk. Real commits keep their own subject line, which sometimes names the fix.

## Adding cases

1. Real commit: `uv run python benchmark/new_case.py https://github.com/OWNER/REPO/commit/SHA --kind cve_fix --id cve-YYYY-NNNN-short-name --advisory GHSA-...`
   writes the patch and a `case.toml` with `TODO` labels. Only public repos; never customer code.
2. Planted / decoy: make the edit in a clone of the target repo, then
   `git diff > benchmark/cases/<id>/change.patch` and write `case.toml` by hand
   (`source_url` = `https://github.com/OWNER/REPO/tree/<base sha>`, `base_commit` = that sha).
3. Fill in the labels with the guide above; keep patches under 400 changed lines.
4. Put about every third new case of each kind in `holdout`, and never move an existing case
   between splits (that would leak holdout cases into tuning). The validator fails when a kind's
   holdout share leaves 20–40%.
5. `uv run python benchmark/validate.py` and `uv run pytest benchmark/tests`.

## How the current cases were made

- **cve_fix**: GitHub Advisory Database (`github/advisory-database`, reviewed advisories
  2020–2025), filtered to PyPI/npm/Maven/Go advisories with exactly one `.../commit/<sha>`
  reference in a curated list of web frameworks and web apps, CWE mapped to a category, quotas per
  ecosystem and category, at most two per repository, highest severity first. The commit was
  fetched with `git fetch --depth=2 origin <sha>` and stored with `git show` (merge commits: diff
  against the first parent). Docs-only and duplicate commits were dropped. Every label was checked
  against the diff, not only the advisory text.
- **planted**: hand-written edits against the upstream repos at the commits in `base_commit`,
  stored with `git diff`.
- **benign**: recent non-merge commits of 8–250 changed lines whose subject and paths have no
  security words, then read one by one; anything touching auth, permissions, timeouts, host or
  header parsing was skipped.
- **split**: within each kind, cases sorted by sha256 of the id; positions 2, 5, 8 of every 10
  are holdout.

## Results

`results/<timestamp>_<model>.json` holds the run settings, the metrics, per-kind metrics, and
every run's prediction and full assessment.

Reference run with the built-in keyword baseline (`--engine builtin --model builtin`, all 152
cases, `results/20261104-152203_builtin.json`): detection recall 35.9%, false alarms 16.3%,
category F1 0.563, risk within one 59.2%, test recall 36.5%, guard 100%. Fix commits are the hard
part (13% raised): they rarely contain an obviously dangerous line, so the engine has to read what
the change does to a control.
