# Security Change Intelligence Engine — build spec (v0, Nov 4 2026)

Hackathon entry for the AppSec AI Hackathon 2026 (1 Nov – 31 Dec). Team: Abdelrahman Eladwy (lead),
Ahmed Tamer, Ahmed Ibrahim. Execution plan: https://claude.ai/artifact/NtbVHSGET1jS8o5wq2sdnE

The engine reads a code change (merge/pull request), explains its security impact, and selects
security tests to run **on top of** the mandatory baseline scans. Low-risk changes keep the fast
path; risky changes get targeted tests and a human reviewer.

**Hard rule (enforced in code, tested): the AI can only add tests or raise risk. It never removes
a baseline test and never lowers the deterministic risk floor.**

Scope: public open-source and intentionally vulnerable apps only. No customer code. Because of
that, a hosted model (Anthropic API) is allowed here, next to local Ollama models.

This file is the contract between the parallel workstreams. Change it only by agreement; if you
must, change it in the same PR and say so in the PR description.

## Layout (monorepo)

```
change-intel/
  SPEC.md               this file
  pyproject.toml        uv project, package `change_intel` (src layout), CLI `change-intel`
  src/change_intel/     engine (workstream A)
  rules/                deterministic detection rules (workstream D)
  policy/tests.toml     test catalogue: baseline + added tests per category (workstream C owns)
  ci/                   GitHub Actions templates + test runner glue (workstream C)
  benchmark/            labelled cases + scorer (workstream B)
  tests/                pytest
```

Runtime deps: keep small (`httpx`, `unidiff` or own diff parser, `tomli` not needed on 3.12).
Python 3.12, `uv sync`, `uv run pytest`. Must work on Windows and Linux.

## Input

A change is one of:
- `--repo PATH --base REF --head REF` (git diff computed by the engine), or
- `--diff FILE.patch [--repo PATH]` (unified diff; repo checkout optional, used for context reads).

## Categories (fixed enum)

`authentication`, `authorization`, `data_access`, `input_handling`, `crypto_secrets`,
`dependencies`, `infrastructure_iac`, `containers`, `ci_cd_pipeline`, `security_config`,
`logging_errors`. (`security_config` = CORS, cookies, headers, CSRF, debug flags, TLS settings.)

Risk levels (ordered): `none` < `low` < `medium` < `high` < `critical`.

## Deterministic signals (rules/, workstream D)

`rules/paths.toml` — path/filename patterns → category + min_risk, e.g. `**/auth/**`,
`**/*login*`, `package.json`/`requirements*.txt`/`pom.xml`/`go.mod` → dependencies,
`**/*.tf`/`k8s/*.yaml`/helm → infrastructure_iac, `Dockerfile*` → containers,
`.github/workflows/*` / `.gitlab-ci.yml` / `Jenkinsfile` → ci_cd_pipeline.

`rules/content.toml` — regexes on **added/removed lines** → category + min_risk + id + message,
e.g. removed `@login_required` / `authorize(` / `[Authorize]` (authorization, high), raw SQL string
concatenation (data_access, high), `verify=False`, `md5(`, hardcoded keys (crypto_secrets),
`CORS(... origins="*"`, `DEBUG = True` (security_config), `pickle.loads`, `yaml.load(`,
`subprocess(..., shell=True)` (input_handling).

`rules/semgrep/` — optional Semgrep rules run on changed files only (engine skips if semgrep is not installed).

Signal object:
```json
{"source": "path|content|semgrep|sca|iac|secrets", "id": "authz-decorator-removed",
 "file": "app/views.py", "line": 42, "message": "login_required removed", "category": "authorization",
 "min_risk": "high"}
```
Path signals of structural-role rules (`hint = true` in `rules/paths.toml`: routes, app bootstrap, settings,
middleware dir, ORM/models, migrations) also carry `"hint": true` (only present when true). A hint signal
counts for the floor like any other, but its category is only a hint (see the guard paragraph and `unconfirmed_areas`).
The **deterministic floor** = max(min_risk) over all signals (`none` if no signals).

## Output: assessment.json (engine → CI, benchmark scorer)

```json
{
  "schema": 1,
  "change_id": "string (case id or base..head)",
  "security_relevant": true,
  "risk_level": "high",
  "deterministic_floor": "medium",
  "categories": [
    {"name": "authorization", "confidence": 0.9,
     "evidence": [{"file": "app/views.py", "lines": "40-48", "why": "login_required removed from delete_user"}]}
  ],
  "signals": [ /* signal objects */ ],
  "explanation": "2-6 sentences, plain language, cites files/lines",
  "unconfirmed_areas": [ {"name": "data_access", "source": "model|path", "confidence": 0.6, "evidence": []} ],
  "ast_rules": "ran",
  "tests": {
    "baseline": ["sast_semgrep", "sca_trivy", "secrets_gitleaks"],
    "added": [{"id": "authz_two_user_tests", "reason": "...", "categories": ["authorization"]}]
  },
  "human_review": true,
  "model": "qwen3:8b | claude-sonnet-5-5 | none",
  "errors": [],
  "facts": {"flags": ["deps.added", "deps.changed", "lang:python"], "reasons": {"deps.added": "PyPI pyjwt 2.15.1 added (requirements.txt)"},
            "languages": ["python"], "deps": {"added": [], "upgraded": [], "downgraded": [], "changed": [], "removed": [], "lockfiles": []},
            "files": {"dockerfiles": [], "compose": [], "iac": [], "ci": [], "openapi": [], "manifests": []}}
}
```
**Proven no-effect changes (plan step 22.3, `effect.py`):** with a repository, when every changed file is a modified Python file
whose old and new code are the same apart from the form of a refusal (a 401 / 403 or a login redirect), the model's own claim is
withdrawn before the guard: risk at most `low`, no model area or suggested test. Decided in code, never by a model; the floor and
everything the rules found stay. The withdrawn verdict is in the meta file (`withdrawn_verdict`).

`change_type` (optional, added 15 Nov): what the model says the change does to security:
`weakens_control | security_fix | security_neutral | not_security`. Present only when the model answered.
`weakens_control` and `security_fix` set `risk_level` to at least `medium` (a security fix must be reviewed
and its tests re-run). **Plan step 12.2(b) (added 22 Nov):** a `security_fix` is at least `high` (so `human_review`)
when a firm (non-hint) signal of `authentication`, `authorization` or `crypto_secrets` backs it; the guard notes it as
`raised_by_firm_area`, and `check_invariants` asserts it. It only raises risk. Categories that only the model names (no signal behind them) are kept when the model's
confidence is at least `agent.min_model_category_confidence` (default 0.8), or when the change is medium risk
or more and it would otherwise have no category; signal categories are always kept.
**Plan steps 16-17 (agreed 9 Dec; schema version stays 1):**
- Only with `ast_pairing = true` (off by default, agreed 9 Dec): signals may carry `ast_confirmed` (the id of the AST rule that confirms a paired text hit) or `ast_unconfirmed:
  true` (with `hint: true`): a paired text hit whose AST twin did not fire in a file Semgrep parsed cleanly
  (`rules/ast_twins.toml`, rules/README.md). `deterministic_floor` = the highest `min_risk` of the signals **except**
  `ast_unconfirmed` ones; such a signal still selects its tests and keeps its area as unconfirmed.
- Optional field `manual_pentest` = `{level: none | consider | required, reasons: [{rule, level, why}], hotspots:
  [{file, lines, function, area, why, what_to_try, rule}]}` from `policy/pentest.toml` (`src/change_intel/pentest.py`).
  Advice only: it changes no risk, test or review. A client catalogue with `settings.pentest = "require_signoff"`
  makes a `required` level require the human review (`ci/decide.py`).
  With `agent.pentest_model` (plan step 26.7, off by default) a hotspot may also have `plan = {attacker, check, tries: [{do, hole, safe}], file,
  line, function}`, written by a model and kept only when it quotes a real line and names nothing invented; `need` is its score. Model
  output: escape it. With `agent.pentest_scorers` (plan step 27.2, on by default: Qwen4-35B, asked only when it is one of the run's models) those models score every code change (`score`, 0-100), whatever
  its risk: the level can go up, with a reason and hotspot of rule `model`; `lowered` says why a `required` became `consider`
  (`agent.pentest_lower_under`, 0 = never). With `agent.pentest_agree_at` (plan step 30.1, off = 0) `required` would already come from that score when at least two of three answers name the same danger (R1-R6) and the mean `closed` is under 30. The same answer's `hole` score raises a lower risk to `medium` from `agent.hole_raises_at` (steps 28.1 / 29.2; raises only): the mean of `hole` and `need` over `agent.pentest_asks` (3) answers asked at the same time. The answers are in `meta.json` as `pentest_scores`. `agent.fix_confirm_at` (step 29.3, 0 = off) would withdraw a "security fix" that only the models see when `hole` and `closed` are both low. With `agent.pentest_cut` (0 = off) a low score moves `required` to `consider`, never when a fixed signal stands behind it.
- Optional field `manual_qa` (plan step 19, 13 Dec) = `{level: none | consider | required, reasons: [{rule, label, level,
  why}], hotspots: [{file, lines, function, journey, why, what_to_test: [{scenario, expected}], rule}]}` from
  `policy/manual_qa.toml` (`src/change_intel/manual_qa.py`): does the change need a human QA tester, where, and what to
  check. It reads only the change and the facts flags, never the security risk, categories or model verdict, and it
  changes no risk, test, review or gate. The client PR comment shows a "Manual QA" section (at most three journeys).
  With a model (plan steps 20 and 25) two optional parts are added, both only with what the change or the project backs:
  - a hotspot of the model (`source: "model"`) has `plan = {setup: [..], steps: [{do, expect, broken_if}], recheck: [..]}`. A plan
    that names a path or code found neither in what the model was shown nor in the project is dropped whole.
  - `story = {before, after, file, line, consequence, affected: [{who, workflow, effect, file, line}], why, questions: [..]}`, the
    words of one model, never a mix; `sees_no_need` (a rule asks for a look, the model saw nothing), `not_agreed` (one model
    wanted a test, the level stays `none`) with `look` = that model's first planned hotspot. All text here is model output:
    escape it before showing it.
  Hosted models think before they answer (`agent.qa_thinking`; for the security question only the models in `agent.security_thinking`). With a pair, the first model then
  reads both drafts, as untrusted data, against the code and writes the final answer (`agent.qa_senior`; `meta.qa_drafts` = the
  drafts' levels): it settles a disagreement, still only above the rules' level and up to `qa_model_max_level`. Without a final
  answer the level needs both drafts, as before.
  *Scores first (plan step 25.8):* when every model of the run is in `agent.qa_panel` (the default pair plus Qwen4-35B-A3B, asked for
  this question only), each gives two scores from 0 to 100 (`need`: any manual look; `must`: a full test). The means against
  `qa_need_at` and `qa_must_at` give the level, up to `qa_panel_max_level` and never below the rules' level; the text is written only
  when the level is not `none`. `meta.qa_scores` has them. With three or more models only the first `agent.text_models` (2) write the text. With fewer than two answers, or another model, the way above is used.
  The QA question reads the function around each change and where its names are used (`qa_context.py`, at most
  `agent.qa_context_chars`; private files never), and the pull request's title and description from the file named by
  `CHANGE_INTEL_QA_PR_TEXT`, as untrusted text. The security question gets none of this.

**Field `ast_rules` (9 Dec, optional, schema version stays 1):** whether the Semgrep (AST) rules in `rules/semgrep/` ran: `ran`, `off` (switched off in the config), `not installed`, `no repository checkout` (a `--diff` without `--repo`), `rules not found` or `failed`. When they did not run, only the path and content (text) rules set `deterministic_floor`; the client PR comment says so. Informational: it changes no risk, test or review.

**Contract change (15 Nov, schema version stays 1): `unconfirmed_areas` and signal `hint`.**
`categories` now means the areas the engine *asserts*; `unconfirmed_areas` (optional, written only when
non-empty; `{name, source: "model"|"path", confidence, evidence}`) are areas checked as a precaution. They select
policy tests exactly like categories (test reason `precaution: <area> (unconfirmed, model|path) at risk X`), so
no test is lost by being unconfirmed. Rules of the guard: a category of a firm signal (no `hint`) is always in
`categories`; a category of a hint signal is in `categories` only when a firm signal has the same category or the
model names it with a review `change_type` (or without any `change_type`), otherwise it is in `unconfirmed_areas`
(source `path`); a model-only category is in `categories` only when `change_type` is `weakens_control` or
`security_fix` and no firm signal category exists (or when the verdict has no `change_type`, or it is the best
category kept on a medium+ change that has none), otherwise it is in `unconfirmed_areas` (source `model`).
The model can promote a hint, never demote a firm category. Risk, floor and tests do not depend on this split.
Consumers must read `categories ∪ unconfirmed_areas` where they need "every area checked" (CI selection does).
`facts` (optional, added 14 Nov): what the change touched, read from the diff by `src/change_intel/facts.py`.
Catalogue tests whose `triggers` match `facts.flags` are always in `tests.added` (deterministic, like
the baseline; the guard asserts it and CI re-applies the triggers).
`facts.checks` (added 20 Nov, plan step 2.3): check-like names (auth, permission, role, validate, escape, csrf,
origin, ...) that only the OLD side (`removed`) or only the NEW side (`added`) of a code file has, each
`{"file", "line", "name", "text"}`, plus `removed_count` / `added_count`; tests, docs, config text, imports and
comments are skipped, and a moved check cancels out. Shown to the model as a fact; it never sets the floor.
One flag comes from it (plan step 2.2): `checks.access` when a removed or added name is an access check
(auth but not author, permission, permit, role, admin, owner, acl, access, forbid, unauthori, login); it
triggers `authz_two_user_tests`. A removed name is a good hint that a check went away; an added name is not
always a new check (a trust-all TLS manager also adds one).
A second flag, `checks.path_guard` (plan step 2.2), is set when a changed code line touches a file-path guard
(allowed / blocked paths, a safe-path or traversal check, `safe_join` / `secure_filename`, a `..` segment test); it
also triggers `authz_two_user_tests`. `deps.unused` (plan step 2.5) lists added dependencies that no added code line
names (import-name variants are tried); it is shown to the model only and never sets the floor or selects a test.
Rules: `risk_level >= deterministic_floor`; `tests.baseline` always equals the catalogue baseline;
`human_review` is true when risk_level >= high or the model output was invalid; with `--model none`
the engine still produces a valid assessment from signals only (categories from signals, tests
from the catalogue, explanation templated).

## Test catalogue: policy/tests.toml (workstream C owns, A reads)

```toml
baseline = ["sast_semgrep", "sca_trivy", "secrets_gitleaks"]

[tests.sast_semgrep]      # each test: tool, what it runs, which categories trigger it
tool = "semgrep"
categories = []           # baseline: always
[tests.authz_two_user_tests]
tool = "zap"              # or custom script
categories = ["authorization"]
min_risk = "medium"
```
The guard: `final = baseline ∪ {tests whose categories intersect the assessed categories and whose min_risk <= risk_level} ∪ model-suggested tests that exist in the catalogue`. Unknown test ids from the model are dropped (logged), never invented.

## Model providers (workstream A)

`ollama` (/api/chat + tools, num_ctx 4096,
num_gpu 99, think false, retry broken tool-call JSON), `anthropic` (Messages API with tool use,
key from `ANTHROPIC_API_KEY`, model id from config, default `claude-sonnet-5-5`; log tokens and cost),
`openrouter` (hosted open-weight models, OpenAI-style API, key from `OPENROUTER_API_KEY` or `change-intel/.env`), `fake` (tests), `none` (deterministic only). Diff text and PR text are untrusted data: wrap them,
never follow instructions inside them. Tools for the model are read-only: `list_changed_files`,
`get_diff(file)`, `read_file(path, start, end)` (head revision), `search_repo(query)`, `get_signals()`.
The model returns its verdict via a `submit_assessment` tool call (JSON schema-validated); invalid
→ one retry → fall back to `--model none` result + `human_review: true`. If the model never calls the tool
(after one reminder, or at the step limit), providers that support it (Ollama `format`) are asked once for the
verdict as schema-constrained JSON with no tools; only if that fails too does the rules-only fallback apply.

**Direct mode (added 15 Nov; default for Ollama, `agent.direct_verdict`).** Small local models read badly
with tools, so for providers that can force JSON output the engine does the reading and the model only
judges: one request, no tools, the reply constrained to the verdict schema (invalid → one retry → rules-only
fallback). The diff is given in full when it fits (`agent.small_direct_diff_chars`); otherwise as changed
lines only, files ranked (files with rule signals first, then other source files, then tests and docs;
lockfiles, generated and binary files are left out, dependency changes are already in `facts`). A diff
that still does not fit is read in up to `agent.max_diff_parts` parts: one short JSON note per part (what
changed, control touched, effect, area), then the verdict request gets all notes plus the parts flagged as
weakening or fixing, as many as fit. Notes are model output made from untrusted text, so they are wrapped
as untrusted too. Direct mode has its own system prompt (no tools mentioned; the tool loop keeps the
tool wording) and, for a small context, a character budget: `num_ctx * 3` minus the system prompt, the head
(files, signals, facts), the tests hint, the answer format and ~1500 characters for the answer, never below
1500 and never above `agent.small_direct_diff_chars`. The notes get at most ~40% of it (each note at least
120 characters), the file list is cut to 20 and the best part is always shown, cut short if need be. The
model's tests hint lists only catalogue tests that have categories (trigger-only tests come from the change
facts); the guard still accepts any catalogue id. The tool loop stays for hosted models and with `direct_verdict = false`; there, a long
diff starts with its most telling part and `get_diff(file, part=N)` pages through long files.

Verdict fields (tool call and direct mode): `what_changed`, `control_touched` (the security control the
change adds, removes or alters; asked first so the model reasons before it labels), `change_type`,
`risk_level`, `security_relevant`, `categories` (name, confidence, evidence), `explanation`,
`suggested_tests`. A `security_fix` whose `control_touched` names no concrete control ("none", or only an
area name) is treated as `security_neutral`: this only undoes the model's own label, never the floor. A dropped label
leaves a trace: `fix_label_dropped` in the model verdict and in the guard notes (`meta.guard`).

**OpenRouter direct mode (added 18 Nov).** `OpenRouterProvider` can force JSON too (`response_format` json_schema
with `provider.require_parameters`), so hosted models run in direct mode like Ollama: one request, no tools, about
3.5k input tokens per case instead of ~29k. Exact USD cost per request is kept in the usage figures.

**Area classifier (`agent.classify_areas`, default false).** After the verdict, for changes the model found
security-relevant (or rated medium or more, or typed as a fix or weakening), one more JSON question asks which of
the 11 categories the changed lines touch, each with the changed line that shows it. A category is added only
when that quoted line really appears in the diff. It only adds categories, never removes any, and a failed or
invalid answer changes nothing, so the guard invariants hold. Added areas are listed in `model_verdict.areas_added`.

**Second look at a fix label (`agent.confirm_fix_label`, providers that can force JSON).** When the
`security_fix` label alone would raise a change to medium (floor below medium and the model's own risk
below medium), the model gets one narrow question with the diff: which changed line adds or corrects a
security control, what it blocks, and whether existing code accepted that before. "Not a control" or
"nothing was weak before" turns the label into `security_neutral`; no clear answer keeps the label (the
side that runs more tests). The answer is kept in `meta.json` (`model_verdict.fix_evidence`).

## Benchmark (workstream B)

`benchmark/cases/<case_id>/case.toml` + `change.patch` (diff stored in repo; no network at eval time).
```toml
id = "cve-2021-xxxx-flask-app"
kind = "cve_fix | planted | benign | decoy"
split = "dev | holdout"          # ~30% holdout, stratified by kind
project = "owasp/juice-shop"
source_url = "https://github.com/.../commit/<sha>"   # provenance
[labels]
security_relevant = true
categories = ["authorization"]
risk_level = "high"
required_tests = ["authz_two_user_tests"]
notes = "why"
```
For CVE fixes, the interesting change for the engine is the one that **introduced or touches**
the vulnerable code; a fix commit itself is also security-relevant (it changes auth/validation
logic). Label both kinds clearly in `notes`.

Scorer: `uv run python benchmark/score.py --model none|qwen3:8b|claude-sonnet-5-5 [--split dev|holdout] [--repeat N]`
runs the engine on each case, writes `benchmark/results/<timestamp>_<model>.json`, prints:
detection recall, false-alarm rate (benign/decoy raised above low), category F1, risk-level within-one
accuracy, policy test recall (test-selection recall before plan step 23.4), guard invariant (must be 100%), time and tokens per case.
Targets (from the plan): recall ≥ 90%, false alarms ≤ 15%, category F1 ≥ 0.80, risk within one ≥ 85%,
test recall ≥ 90%, guard 100%.

## CI (workstream C)

`ci/github/change-intel.yml` — reusable workflow for a target repo: on pull_request, job 1 baseline
scans (always), job 2 `change-intel assess` → assessment.json artifact + PR comment, job 3 matrix of
added tests from assessment.json (Checkov, Trivy config/image, hadolint, actionlint + zizmor,
ZAP baseline/full against a service started in the job, Semgrep deep rulesets). Validate every
workflow with actionlint. `ci/render_comment.py` renders the PR comment from assessment.json.
`ci/matrix.py` turns assessment.json + policy/tests.toml into a GitHub Actions matrix JSON.
`demo/` holds a small target app (or instructions to fork OWASP Juice Shop) for an end-to-end demo.

## Done means

Each workstream: code + pytest tests passing on Windows and Linux, a short README section, pushed
on its branch with a PR to `main`. No secrets in the repo. No customer data.
