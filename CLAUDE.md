# Security Change Intelligence Engine: team context

Read this first. It is the shared context for everyone on the team and for their Claude sessions:
what we are building, the rules we work under, how to run everything, and where we stand.
Last updated: 31 Dec 2026.

> **Binding: the accuracy plan.** All work that changes the engine's accuracy follows
> [docs/accuracy-plan.md](docs/accuracy-plan.md), step by step and in order (agreed 19 Nov 2026).
> - Every pull request names its plan step in its description: `Plan step: 2.1`, or `Plan step: none (<why>)`
>   for work outside the plan. The `plan check` workflow fails a PR without it.
> - **Claude sessions:** before you change prompts, rules, categories, test triggers, the catalogue, the
>   benchmark or the merge / dependency / fix logic, name the plan step it belongs to. If it belongs to no step,
>   or to a step whose dependencies are not done, stop and ask the user; do not start it on your own.
> - Method: tune on `dev` only; the holdout is scored once per milestone (M3 and final both moved to 21 Nov by team agreement; no scoring left after that), never used for tuning;
>   3 repeats per model run (a quick exploratory run may use 1 pass, marked as such; never for a decision, a reference or a holdout); misses found in the live suite, M3 suite, feature pack or demo repo become new dev
>   cases from other projects before anything is changed.
> - Record each finished item in the plan's progress log and in section 6.
> - Changing the plan needs the whole team's agreement and its own PR that edits the plan first.

## 1. What this is

Our entry for the **AppSec AI Hackathon 2026** (1 Nov to 31 Dec 2026). Each team builds one AI agent.
Entries are judged on a working demo and measured accuracy, with check-ins roughly every two weeks.

**Main objective: make pipeline test phases smaller and smarter.** On every push / merge request the
engine reads the code change, decides whether it is security-relevant, names the security areas it
touches, rates its risk with evidence (files and lines), and **selects which extra security tests to
run on top of the mandatory baseline scans**. Low-risk changes keep the fast path (baseline only);
risky changes get targeted tests and a human reviewer.

**Hard rule, enforced in code (`change-intel/src/change_intel/guard.py`) and checked by the benchmark
and CI: the AI can only add tests or raise risk.** It never removes a baseline test and never lowers
the risk set by the deterministic rules. Any change that could break this rule needs the whole team's
agreement.

| Member | Role |
|---|---|
| Abdelrahman Eladwy | Team lead, DevSecOps: CI/CD integration and test policy |
| Ahmed Tamer | Agent and model lead |
| Ahmed Ibrahim | Benchmark and detection lead |

**Organizer rules we must keep:**
- Public open-source and intentionally vulnerable apps only. **Never put customer code or data in this
  repo, in a benchmark case, or in a prompt to a hosted model.**
- **Model size limit:** 350B total parameters or fewer for the complete project (for Mixture-of-Experts
  models, count total parameters, not active ones). GLM-4.7 is 355B: only with management's approval (given 18 Nov).
- Plans and reports go to the organizer (Teif Alqurashi) and the supervisor only.
- Budget: USD 100 per team. Check with the team before spending any money (API credit, etc.).

## 2. Repository layout

```
CLAUDE.md                     this file
README.md, docs/README.md     front page, index of the documents (older ones in docs/archive/)
.github/workflows/            CI: engine tests + rules-only benchmark, CI-scripts tests (Linux + Windows), plan check,
                              `measure tests` (test runtimes, 5.1), nightly full-scan trial, weekly advisory pack (D3)
change-intel/
  SPEC.md                     contract between the parts (read it before changing interfaces)
  README.md                   engine usage, models, config
  src/change_intel/           the engine
    change.py                 change input: diff per file, added lines, safe read-only file access
    signals.py                runs rules/check.py + Semgrep on changed files (added lines only)
    agent.py                  system prompt, read-only tools, tool loop, verdict validation
    llm.py                    model providers: ollama, openrouter, anthropic, fake
    facts.py                  change facts: languages, dependency changes, Docker/IaC/CI files
    guard.py                  builds the final assessment, asserts the invariants
    policy.py                 reads the test catalogue
    effect.py                 proof in code that a change alters only the form of a refusal (plan step 22.3)
    engine.py, cli.py         library API and `change-intel assess | merge-check | depfix | check`
    merge_check.py            M3: logic bugs that appear only when two branches are merged
    merge_django.py           Django views, their paths and controls for the merge check (plan step 26.4)
    merge_js.py               JS / TS routes, controls and signatures for the merge check (plan step 3.1)
    fixsym.py                 vulnerable functions from advisories' fix commits, for `reach` (plan step 3.3)
    lockfiles.py              dependencies of dependencies from npm / yarn / pnpm / poetry / uv / Pipfile lockfiles (3.4)
    depfix.py                 M3: verified dependency upgrade (branch + patch, never merged)
    sources.py, advisory_pack.py  mirrors and the offline advisory pack for the dependency check (roadmap D3)
    config.py                 all settings (override with change-intel/config.toml)
  rules/                      paths.toml (40 path rules), content.toml (183 regex rules),
                              semgrep/ (54 AST rules), ast_twins.toml (step 16), check.py (rule runner, also a CLI)
  policy/tests.toml           test catalogue: 3 baseline + 25 added tests, by category, risk and change facts
  policy/measured_minutes.toml  measured runtime per test on GitHub (plan step 5.1; ci/measure/durations.py writes it)
  ci/                         GitHub Actions templates (PR pipeline, nightly depfix, nightly full scan), gate/guard
                              scripts, two-user authz tester, measure/ (runtime measurement)
  Dockerfile, .dockerignore   engine container image (docs/engine-image.md); the PR pipeline's `engine-image` input
  demo/                       small Flask app + 3 patches (benign, dependency bump, authz removal)
  benchmark/                  labelled cases (dev 263, practice split dev_open 53, sealed holdouts), scorer (`--rescore`), labelling guide, results/
  feature_pack/               35 end-to-end scenarios for a real model (not the benchmark): run.py, cases.py
  tests/                      engine + rules tests
```

## 3. How it works

```
change (git base..head, or a .patch)
  ├─ 1. deterministic signals: path rules, content rules, Semgrep on changed files
  │      → floor = highest min_risk of any signal
  ├─ 2. AI risk assessor (optional): read-only tools list_changed_files, get_diff, read_file,
  │      search_repo, get_signals → must end with a submit_assessment tool call (validated)
  │      invalid answer → one retry → rules-only fallback with human_review = true
  │      diff / file / PR text wrapped as <untrusted> data (prompt-injection defence)
  └─ 3. policy guard (code, not prompt) → assessment.json
         risk = max(floor, model) · categories = signals ∪ model
         tests = baseline ∪ catalogue matches ∪ model suggestions that exist in the catalogue
         human_review when risk ≥ high or the model failed
```

Categories (fixed): authentication, authorization, data_access, input_handling, crypto_secrets,
dependencies, infrastructure_iac, containers, ci_cd_pipeline, security_config, logging_errors.
Risk: none < low < medium < high < critical.

## 4. Setup and run

Needs Python 3.12 and [uv](https://docs.astral.sh/uv/). Optional: [Ollama](https://ollama.com) for a
local model, Semgrep (`uv tool install semgrep`) for the Semgrep rules. All commands run from
`change-intel/`.

```bash
uv sync
```

Assess one change:

```bash
uv run change-intel assess --diff benchmark/cases/planted-express-cors-reflect/change.patch --text
```

```bash
uv run change-intel assess --repo ../some-repo --base main --head feature-x --model qwen3:8b --out assessment.json --summary summary.md --meta meta.json
```

**Models (`--model`):**

| Value | Where it runs | Notes |
|---|---|---|
| `none` (default) | rules only | free, deterministic, ~0.1 s per change |
| `qwen3:8b` (any Ollama name) | local Ollama | `ollama pull qwen3:8b`; 4K context so it fits a 6 GB GPU (settings in `config.py` `OllamaSettings`) |
| `openrouter:<vendor/model>` | OpenRouter (hosted) | e.g. `openrouter:google/gemma-4-31b-it`, `openrouter:z-ai/glm-4.7`; models joined by `+` assess together (default since 1 Jan 2027: `openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b`, plan step 26.3; the nightly fixes use Gemma); only the third model thinks; exact cost per case recorded |
| `claude-*` | Claude API | implemented, unused (no API key) |

**OpenRouter key:** put `OPENROUTER_API_KEY=...` in `change-intel/.env` (git-ignored) or set the
environment variable. **Never commit a key**, never paste it into an issue or PR. The account needs
loaded credit: a key's spending limit is not money (see status below).

Check a model answers: `uv run change-intel check --model qwen3:8b`

**Tests** (run each suite on its own; they have separate `conftest` helpers):

```bash
uv run pytest
```

```bash
uv run pytest benchmark/tests
```

```bash
uv run --with pytest --with pyyaml --with flask==3.1.2 python -m pytest ci/tests demo/tests
```

If pytest fails with `PermissionError` on its temp folder (sandboxed shells on Windows), add
`-p no:cacheprovider --basetemp=<a folder you can write>`.

**Benchmark:**

```bash
uv run python benchmark/score.py --model none --split dev
```

Options: `--model qwen3:8b` / `--model openrouter:qwen/qwen3-235b-a22b-2507`, `--split dev|holdout|all`,
`--repeat 3` (models vary run to run), `--case "planted-*"` (glob), `--quiet`. Results are saved to
`benchmark/results/<time>_<model>.json`. The report shows `model fallbacks N`: cases where the model
failed and the rules answered. **If it is not 0, the run does not measure the model.** The run stops
by itself if the API reports no credit (HTTP 402) three cases in a row.

Demo: see `change-intel/demo/README.md`. CI integration: `change-intel/ci/README.md`.

## 5. Benchmark and metrics

**493 cases on 13 Dec** (each a `change.patch` + `case.toml` with labels and source URL). **dev 263** (135 real CVE fixes or
reversed fixes, 41 planted, 49 benign, 38 decoys) and four sealed holdouts, every one already scored and never to be tuned on:
`holdout` 62, `holdout2` 30, `holdout3` 76, `holdout4` 62. History: 220 cases with 158 dev on 20 Nov, 197 dev on 22 Nov (step 7),
263 dev on 23 Nov (step 13); results before those dates are on the smaller sets. **Model results before 12 Dec showed the model
the case name** (plan step 18): they are likely a little high; the current dev reference is step 18's.
Labelling guide: `change-intel/benchmark/README.md`.

| Metric | Target |
|---|---|
| Detection recall (cve_fix + planted predicted ≥ medium) | ≥ 90% |
| False-alarm rate (benign + decoy predicted ≥ medium) | ≤ 15% |
| Category F1 | ≥ 0.80 |
| Risk within one level | ≥ 85% |
| Test-selection recall (required tests selected) | ≥ 90% |
| Guard invariant | 100% (hard fail) |

**Method rules:** tune only on `dev`. Score `holdout` once per milestone, never tune on what it shows.
Repeat model runs 3 times (exploratory runs may use 1 pass, marked `1 pass, exploratory`, never for a decision). Add new cases with `benchmark/new_case.py` and check them with
`benchmark/validate.py`.

## 6. Status (history, newest at the end; last entry 31 Dec 2026)

**Built and merged:** engine, rules, test catalogue, CI templates, demo, benchmark, Linux + Windows CI.
**New (18 Nov, branch `phase5-minutes-saved`):** minutes-saved metric in the benchmark report (estimates, see
section 8).
**New (14 Nov):** OpenRouter provider; benchmark reports model fallbacks and stops when credit runs out.
**Phase 1 of the test selection plan (14 Nov):** change facts (`src/change_intel/facts.py`) and
fact-triggered tests (`triggers` in `policy/tests.toml`), new `sca_new_packages` check
(`ci/deps/new_packages.py`). Details: `docs/archive/test-selection-plan.md`.
**Phase 3 (16 Nov, branch `phase3-containers-iac`):** the image scan builds only Dockerfiles whose build
context the change touched (`scope = "changed"`, fail closed); new trigger-only `iac_kube_linter`
(Kubernetes / Helm); self-tests for hadolint, image scan, Checkov, Trivy config, kube-linter (run in Linux
CI); demo patch `04-dockerfile-change` triggers the image scan. Rules rate it `low` (label `medium`): no
rule sees a removed `USER` line yet.
**Phase 4 (16 Nov, branch `phase4-dast-variants`, stacked on phase 3):** new change facts `routes` (HTTP route
added/removed/changed, 9 framework families) and `templates` (template lines that render data, raw output,
scripts or forms; text-only edits do not count). They trigger the ZAP baseline; new trigger-only
`dast_zap_api` scans each OpenAPI file (not_applicable without one; skipped and fail closed when there is one
but no app). Full active scan unchanged (high risk only). Demo patch `05-new-endpoint`. Dev rules-only scores
unchanged; tests added per case 3.17 -> 3.27.
**New (15 Nov, branch `model-precision-and-fix-detection`):** the model reports a `change_type`
(`weakens_control | security_fix | security_neutral | not_security`); the guard raises
`weakens_control` and `security_fix` to at least medium. Categories only the model names need
confidence ≥ 0.8 (`agent.min_model_category_confidence`; signal categories always kept). If the model
never calls `submit_assessment`, Ollama is asked once for schema-forced JSON before the rules fallback.
Narrower category definitions and a stricter `security_fix` definition in the prompt. See SPEC.md.

| Dev split (107) | Rules only | qwen3:8b 14 Nov | qwen3:8b 15 Nov, PR #2 code | qwen3:8b 15 Nov, PR #2 + fixes | qwen3:8b 16 Nov, category fix | Target |
|---|---|---|---|---|---|---|
| Detection recall | 75.0% | 84.7% | 96.8% | **97.2%** | 96.8% | ≥ 90% |
| False-alarm rate | 0.0% | 0.0% | 7.6% | 6.7% | 8.6% | ≤ 15% |
| Category F1 | 0.756 (0.827 with hints) | 0.672 | 0.739 | 0.723 | **0.835** | ≥ 0.80 |
| Risk within one | 85.0% | 92.5% | 95.3% | **96.0%** | 95.6% | ≥ 85% |
| Test-selection recall | 82.6% | 90.8% | 93.6% | **95.1%** | 95.4% | ≥ 90% |
| Guard invariant | 100% | 100% | 100% | 100% | 100% | 100% |
| Time per change | 0.1 s | 25 s (median 18 s) | 12.0 s (median 10.7 s) | 14.7 s (median 11.5 s) | 19.4 s (median 14.4 s) | |
| CVE fix commits caught | 51.3% | 70.3% | 93.7% | **94.6%** | 93.7% | |
| Same risk in all 3 runs | | | 93.5% | **98.1%** | 97.2% | |
| Model fallbacks | | 3 | 0 (of 321) | 0 (of 321) | 0 (of 321) | 0 |

All 15 Nov runs: 3 repeats, laptop RTX 4050 6 GB, direct mode (below). Result files in
`change-intel/benchmark/results/`: `20261115-134221_qwen3-8b.json` (PR #2 code as pushed) and
`20261115-144659_qwen3-8b.json` (PR #2 + fixes). Earlier 15 Nov files (`074557`, `081825`, `092201`) are
from code before direct mode.

**What PR #2 added (15 Nov, Abdelrahman):** the model reports a `change_type`
(`weakens_control | security_fix | security_neutral | not_security`); the guard raises
`weakens_control` and `security_fix` to at least medium. Categories only the model names need
confidence ≥ 0.8 (`agent.min_model_category_confidence`; signal categories always kept).
*Direct mode* (`agent.direct_verdict`, default for Ollama): no tool loop; the engine feeds the diff
(ranked, changed lines only, in parts with one short note per part when long) and the model answers once
in JSON forced to the verdict schema, starting with `what_changed` and `control_touched`.
*Second look* (`agent.confirm_fix_label`): when only the fix label would raise a change to medium, one
narrow question must confirm it. See SPEC.md.

**Fixes on top (15 Nov, branch `pr2-finish`):** direct mode has its own prompt with no tool wording and a
context budget (diff + notes + file list fit `num_ctx`); `OllamaProvider` request code de-duplicated;
the reviewer's claim in the second look is wrapped as untrusted; new guard invariant (a fix or weakening
change is at least medium); reasons capped and duplicate suggested tests removed; unknown risk levels no
longer crash; a dropped fix label is recorded (`fix_label_dropped`); the "names no control" check no
longer drops real fixes like "No check existed before; now verified" (own commit, revertable).

**Category fix (16 Nov, branch `category-precision`):** the engine now reports only categories it can back.
A category only the model names is reported when the model also says the change fixes or weakens a control
(and no rule category exists); 9 structural path rules (routes, app bootstrap, settings, middleware, ORM /
models, migrations) are *hints* (`hint = true` in `rules/paths.toml`). Everything else goes to a new
`unconfirmed_areas` field, which **still selects the same tests** (reason `precaution: ...`), so no test is
lost and the floor is unchanged. Category F1 0.723 → 0.835 (precision 63% → 85%); the old definition
(categories + unconfirmed) is printed as `category F1 with unconfirmed areas` (0.720). Tests added per case
4.58 (3.32 before) is mostly phase 2 language triggers. A prompt change tried with it (clearer category
definitions) was reverted: qwen3:8b then called 25 more CVE fixes neutral (detection 85.7%, file
`20261115-195227_qwen3-8b.json`). Result file of the kept code: `20261115-211734_qwen3-8b.json`.

**M3 first versions (18 Nov, branch `claude/peaceful-hopper-b7sz45`):** `change-intel merge-check` and
`change-intel depfix`, both deterministic, no model needed, documented in `docs/m3-merge-check-and-depfix.md`.
Tested on throw-away git repos (`tests/engine/test_merge_check.py`, `test_depfix.py`); **not yet measured on real
history or in the benchmark**, and neither is wired into CI yet.

**Feature pack with GLM-4.7 (19 Nov, 3 repeats, branch `depfix-patch-recount`):** MUST 414/414, SHOULD 228/236,
0 fallbacks, $0.18, 20 min (file `feature_pack/results/20261119-103020_openrouter-z-ai-glm-4.7.json`). The canary never
reached the model; no injection scenario lowered the model's risk; merge-check M01-M05 as expected. The first run
(`20261119-100144_...`, MUST 408/410) failed D01/D02: GLM wrote the right code fix but wrong `@@` line counts, and
git refused the patch. depfix now recounts hunk headers, drops a trailing explanation, refuses a hunk git would have
to place by guessing (`placement_problems`), and gives a patch that does not apply one retry with git's error (no
retry after a guard rejection). Open model-quality misses: A21 (weak reset token) is medium, not high, in all
repeats; A15 (typosquat) and A13 change risk between repeats.

**Live suite (19 Nov, branch `live-suite`, `change-intel/live_suite/`):** fresh code and odd inputs through the CLI and
the CI scripts (not the benchmark; do not tune on it). Real security fixes from GitHub advisories published 6-19 Nov
2026 (37 fixes, 27 of them also reversed as "reverts" that put the hole back, 12 benign commits; Python, JS/TS, Go),
34 odd-input edge cases, 10 scripted model faults, 4 live depfix lookups. GLM-4.7, 3 repeats (file
`live_suite/results/20261119-114807_openrouter-z-ai-glm-4.7.json`, $0.98, 70 min): fixes >= medium 96.4%, reverts
>= medium 92.6%, benign false alarms 0%, right area 95.3%, same risk in all runs 90.8%; rules alone: fixes 8.1%,
reverts 18.5%. Weakest: reverts called `weakens_control` only 75.3% (the model often calls a revert a `security_fix`;
the risk is still right); `js-outstatic-token-to-other-host` (token sent to another host) is `low` in every run.
Bugs found and fixed: a `gate.py` / CLI crash on a non-UTF-8 (cp1252) console made a passing gate exit 1; content
rules were quadratic (a 640 KB diff took 79 s, a 1500-file change hung; now 2 s / 21 s, signals identical); a bad
or missing `--config` gave a traceback or was silently ignored (now `error:` and exit 2); GLM-4.7 sometimes stalled
on the evidence `"lines"` field (1 fallback of 228; reproduced 2 of 2) or wrote a word there: the verdict format now
shows `"lines": "40-48"` and the validator drops anything that is not a line reference (3 of 3 clean after). That
format line is a prompt change: dev was not rerun with GLM after it. Gap: a security test switched off with
`@pytest.mark.skip` is rated `none` (no rule sees weakened tests).

**M3 suite + reachability + call-site mitigation (19 Nov, branch `live-suite`, `live_suite/m3.py`, not the benchmark):**
GLM-4.7, 3 repeats each, about $1.80 in all. *Merge check* (35 planted pairs, 30 real consecutive-commit pairs from
flask / click / hono): structural bugs 45/45, 0 structural false alarms; the emergent check fired on 15 of 135 clean /
real runs only because the model's category list varies between calls, so new areas now count only from deterministic
signals: false alarms 2.2% planted, 0/90 real (files `..._142234_...`, `..._144409_...`; before: `..._132751_...`,
`..._135848_...`). The 4 "emergent" pairs are never flagged as emergent: the weakening branch is already rated high on
its own. *Depfix* (13 real upgrades, real installs, independent re-check of every branch): 38/39 runs right
(`..._154031_...`); fixed: a model patch that drops a used import is undone and retried, no model call when the
install stage fails (a note says why, e.g. "needs Python>=3.10"), a wrong path (`form.js` for `src/form.js`) and a new
line written as a context line are repaired before `git apply`. *New `change-intel reach`* (reachability, read-only):
which advisories the project really reaches, at which file:line; names guessed from advisory text can prove
`reachable`, never "safe" (the first version called 5 of 11 reachable projects safe). Live OSV, 15 projects: GLM 45/45
right, 0 false "safe" (`..._142047_...`); rules only 13/15, 0 false "safe". *New `change-intel mitigate`* (no
upgrade: patch the call site; a mitigation, not a fix): 5 cases with real public PoCs that must work before and fail
after; GLM 13/15 and 14/15 right in the last two runs (`..._154717_...`, `..._152520_...`), every produced branch
re-checked with the PoC blocked; misses are model diffs / code that fail the tests (nothing changed). The PoC stage
caught a model rewrite of `_.zipObjectDeep` that removed the call but kept the prototype-pollution hole.
Docs: `docs/m3-merge-check-and-depfix.md` sections 3-4.

**First run on GitHub (19 Nov, branch `demo-repo-run`, rules only):** private repo `abdelrahman-eladwy/change-intel-demo`,
the Notes demo app with the engine copied in (`demo/setup_demo_repo.py --vendor-engine --m3 [--refresh]`), 8 PRs. All
jobs ran (baseline, assessment, merge check, dependency check, comment, added tests incl. ZAP, image build, two-user
harness, gate). 01 benign: fast path, gate passes. 03 removes `@login_required` + owner check: baseline passes, the added
two-user test finds the IDOR (bob and anonymous delete alice's note). 06 pins PyYAML 5.3.1 with `FullLoader`: dependency
check `reachable` at `app.py:182` -> review. 07 (new POST route) vs 08 (CSRF decorator on every write route): no git
conflict; the merge check flags 07 against the open 08, and after 08 merged, against the base branch. 02 / 04: real
image findings (a HIGH zlib CVE in the slim base image; 111 in the full image). **Bugs found and fixed:** (1) the
`human-review` job passed by itself when the environment had no required reviewers (GitHub offers them on private repos
only with Enterprise): it now fails unless the run's approval record shows an approval (`actions: read`; the caller
must grant it); (2) the event's `base.sha` is not the base branch now (GitHub sets it when the PR is opened), so the
merge check compared PRs with an old `main` and the engine came from it: the plan job now reads the base branch from
GitHub's merge commit and diffs from the merge base; (3) `control_gap` ignored HTTP methods (a CSRF check on the write
routes flagged a new GET route): routes now carry their methods, unknown = any; (4) the engine copy inherited CRLF
from a Windows checkout. Rules-only dev benchmark unchanged; M3 planted pairs unchanged.
*Same 7 open PRs with GLM-4.7* (`OPENROUTER_API_KEY` secret in the demo repo, one pass, $0.016, 0 fallbacks; a demo,
not the benchmark: do not tune on it): risk at the intended level on 5 of 7 (rules only: 3 of 7), all within one level.
GLM caught what the rules missed: the removed non-root `USER` (04: medium, rules low) and the YAML deserialization RCE
(06: high, rules medium), with correct file:line explanations. Misses: 02 (dependency bump + unused PyJWT) stays `low`
(intended medium); 07 (new route with login + owner check) is called a `security_fix`, so the guard raises it to medium
(intended low).

**Engine review fixes (18 Nov, branch `claude/peaceful-hopper-b7sz45`, rules-only dev scores unchanged):** the model
could not `get_diff` dotfiles (`.github/workflows/...` was read as `github/...`); a malformed verdict
(`evidence: 5`) or any non-`LLMError` provider bug crashed the engine instead of falling back (now rules-only +
human review); in on-disk mode (`--diff` + `--repo`) the model's `read_file` / `search_repo` could read `.git/config`
(a CI checkout keeps its token there) and `.env` files (now withheld: `agent.private_path`); non-ASCII file names
were left git-quoted (`vues_\303\251.py`), so Semgrep, facts and the model could not read them; the untrusted
wrapper could be closed with `</UNTRUSTED>` / `</untrusted >`; guard invariants were `assert`s, which `python -O`
removes (now `GuardViolation`, still an `AssertionError`). Regression tests: `tests/engine/test_hardening.py`.
Note: rules-only dev numbers are now on 113 cases (6 CVE cases added 18 Nov): recall 70.5%, false alarms 0%,
category F1 0.798, risk within one 82.3%, test recall 79.5%.

**Remaining gaps:** false alarms are a few ordinary bug fixes / decoys labelled `security_fix`; CVE fixes
have the lowest category F1 (0.75).
The 12 labels flagged for review were decided 20 Nov (plan step 1.2, reason in each `case.toml` as `label_review`):
3 changed (webgoat-admin-permitall + authentication; flask-ci-secrets-on-pr high -> medium, crypto_secrets dropped;
struts-csrf security_config dropped), 11 kept. Rules-only dev on the new labels: category F1 0.812, test recall
80.2% (other measures unchanged, `20261120-091045_none.json`). Test-policy decision (21 Nov, made by Ahmed Tamer's
session at his request): `dast_zap_baseline` also runs for `data_access` (in place since plan step 2.2, now confirmed).

**Holdout (45 cases), scored once with qwen3:8b (16 Nov, 3 repeats, `main` a6e3c9e, laptop RTX 5050 8 GB).**
Do not tune on it: fixes for what it shows must be designed and measured on dev only.

| Holdout split (45) | Rules only (14 Nov) | qwen3:8b (16 Nov) | qwen3:8b on dev, same code | Target |
|---|---|---|---|---|
| Detection recall | 38.7% | 83.9% | 96.8% | ≥ 90% |
| False-alarm rate | 0% | **33.3%** | 8.6% | ≤ 15% |
| Category F1 | | 0.664 | 0.835 | ≥ 0.80 |
| Risk within one | | 83.0% | 95.6% | ≥ 85% |
| Test-selection recall | 51.1% | 87.9% | 95.4% | ≥ 90% |
| Guard invariant | 100% | 100% | 100% | 100% |
| CVE fix commits caught | | 75.0% | 93.7% | |
| Same risk in all 3 runs | | 93.3% | 97.2% | |
| Time per change | | 13.1 s (median 10.9 s) | 19.4 s | |
| Model fallbacks | | 0 (of 135) | 0 | 0 |

Result file: `change-intel/benchmark/results/20261116-100435_qwen3-8b.json`. The model lifts unseen-data
recall from 39% to 84% and the guard never failed, but dev overstated it: recall is 13 points lower and false
alarms are four times higher (benign 37%, decoys 27% raised to medium; only 14 harmless holdout cases, so the
rate is noisy). The 15 Nov tuning (fix label, second look, categories) fits dev better than new data.

**What the 14 Nov numbers meant:**
- The rules overfit the dev set (75% dev vs 39% holdout recall). Most remaining detection must come
  from the model.
- The 14 Nov columns use the rules of 14 Nov (PC with RTX 2060). qwen3:8b answered on 104 of 107
  cases (3 times it did not call submit_assessment, so the rules answered).
- The model adds the most on real CVE fix commits (51% → 70% caught) and lifts test recall past the
  target, with no false alarms. It lists too many categories (category precision 57%), which pulls
  category F1 down, and it over-rates risk on 21% of cases.
- Weakest kind is still CVE fix commits. Precision is excellent; the guard never failed.
- Result files: `change-intel/benchmark/results/20261114-134617_none.json` (rules only) and
  `20261114-134638_qwen3-8b.json`. The qwen3:8b holdout score is above (16 Nov).

**Hosted model: GLM-4.7 (18 Nov).** Management approved GLM-4.7 (355B, over the 350B limit) on 18 Nov.
OpenRouter credit works. Chosen hosted model: `openrouter:z-ai/glm-4.7` (1 pass each, so not yet 3 repeats).

| GLM-4.7 (1 pass) | Dev (107) | Holdout (45) | qwen3:8b holdout (3 repeats) | Target |
|---|---|---|---|---|
| Detection recall | 98.6% | 90.3% | 83.9% | ≥ 90% |
| False-alarm rate | 8.6% | 7.1% | 33.3% | ≤ 15% |
| Category F1 | 0.838 | 0.738 | 0.664 | ≥ 0.80 |
| Risk within one | 98.1% | 91.1% | 83.0% | ≥ 85% |
| Test-selection recall | 95.4% | 83.0% | 87.9% | ≥ 90% |
| Guard invariant | 100% | 100% | 100% | 100% |
| Model fallbacks | 1 (of 107) | 0 (of 45) | 0 | 0 |
| Time per case | 17.1 s | 12.8 s | 13.1 s | |
| Cost per run | $0.35 | $0.13 | free | |

Result files: `20261118-071429_openrouter-z-ai-glm-4.7.json` (dev), `20261118-081146_openrouter-z-ai-glm-4.7.json`
(holdout). On dev GLM-4.7 is only a little better than qwen3:8b; on unseen data it is much better (false
alarms 33% → 7%, detection 84% → 90%). Still short on the holdout: category F1 and test-selection recall.
The dev run had 1 model fallback, so it is not a clean model measurement; repeat it. One pass on 45 cases
(14 harmless) is noisy. The holdout is now scored for GLM-4.7: do not tune on it.
**GLM-4.7 direct mode (18 Nov, branch `glm-direct-mode`).** OpenRouter now forces JSON and runs in direct mode (no tool
loop): ~3.6k input tokens per case instead of ~17k; 3 dev passes cost $1.21 (tool loop, 107 cases: $1.05). Dev, 113 cases, 3 passes, 0 fallbacks: detection 98.3%, false alarms 2.9%, category F1 0.846, risk
within one 98.8%, test recall 94.0%, same risk in all runs 94.7% (file `20261118-180855_openrouter-z-ai-glm-4.7.json`;
the old tool loop on the 107 old cases scored 99.1 / 4.8 / 0.845 / 98.1 / 95.1, file `20261118-092330_...`).
An optional area classifier (`agent.classify_areas`, default off) was tested on the same cases, 3 passes: detection 96.2%,
category F1 0.837, test recall 94.6%, +13% cost, 1 fallback. No gain, so it stays off. The OpenRouter request timeout
is now 90 s (GLM has random slow spikes of 100-300 s). The holdout was not rerun.
**Plan step 1.1 (20 Nov, branch `claude/kind-galileo-4yz0gj`):** GLM-4.7 rerun on dev with the current code
(`main` bf26b41, includes the evidence `"lines"` prompt change), 113 cases, 3 passes, 0 fallbacks: detection 97.0%,
false alarms 0.9%, category F1 0.834, risk within one 97.6%, test recall 94.0%, same risk in all runs 93.8%, CVE fixes
raised 94.6%, $0.92 (file `20261120-072747_openrouter-z-ai-glm-4.7.json`). Within about one point of the 18 Nov run on
every measure (fewer false alarms, slightly lower detection). Rules only unchanged (`20261120-072704_none.json`).
**Plan step 1.4 baseline (20 Nov, after 1.2 labels and 1.3 cases; dev = 129 cases):** GLM-4.7, 3 passes, 0 fallbacks:
detection 97.4%, false alarms 5.2%, category F1 0.859, risk within one 98.2%, test recall 94.9%, same risk in all runs
93.0%, CVE fixes raised 95.3%, $1.04, 12.2 s per case (`20261120-092602_openrouter-z-ai-glm-4.7_relabelled.json`: same
runs rescored after one new case was relabelled benign -> decoy; raw file `..._092602_...json`). Rules only: 70.5% / 0.0% /
0.808 / 84.5% / 80.5% (`20261120-104543_none.json`). False alarms are 8 of 153 harmless runs: `decoy-express-pin-actions`
medium 3/3 (it was low 3/3 in the 1.1 run, same code: model variance), `decoy-pydantic-bytesize-dos-cap` medium 3/3,
`decoy-flask-subprocess-timeout` and `decoy-flask-tf-private-bucket` 1/3 each. This is the baseline for plan steps 2-5.
**Plan step 2.1 (20 Nov, security areas):** dependency path rules are firm only when the change touches nothing but
dependency files (new rule option `hint_unless_alone`; a manifest edited next to code is a hint), `path-input-surface`
is a hint, and the prompt gives one example per area. Hints keep the floor and select the same tests. GLM-4.7, 3 passes,
0 fallbacks: detection 97.0%, false alarms 5.2%, **category F1 0.896** (was 0.859), risk within one 97.7%, test recall
93.2% (was 94.9%), same risk in all runs 91.5%, $1.09 (`20261120-105653_openrouter-z-ai-glm-4.7.json`). Rules only:
category F1 0.808 -> 0.836, everything else unchanged (`20261120-105508_none.json`). The test-recall dip is model-side
(two `not_security` runs; openrefine named `data_access`, which does not trigger the ZAP baseline: plan step 2.2).
**Plan step 2.3 (20 Nov, direction of a change):** 15 reversed-fix cases added to dev (now 144 dev cases, 206 in all);
new deterministic `facts.checks` (check-like names only the old or only the new code has, file:line) shown to the model,
never a floor or a test trigger; one direction rule in the prompt. Dev reverts called `weakens_control`: 55/66 before and
after (a model "looser / stricter" question was tried, 53/66, reverted). Full dev, 144 cases, GLM-4.7, 3 passes, 0
fallbacks: detection 96.8%, false alarms 3.9%, category F1 0.870, risk within one 97.9%, test recall 92.6%, $1.27
(`20261120-125215_openrouter-z-ai-glm-4.7.json`); same 129 cases as 2.1: no harm. Rules only on 144: 65.6 / 0.0 / 0.794 /
81.2 / 74.3 (`20261120-120700_none.json`). Remaining revert misses need knowledge outside the diff.
**Plan step 2.2 (20 Nov, test selection; Abdelrahman's step, team to review):** new deterministic flag `checks.access`
(an access-check name such as permission / role / admin / owner / login only the old or only the new code has) triggers
`authz_two_user_tests`; `dast_zap_baseline` is now also selected for `data_access` (confirmed 21 Nov: needed ZAP scans missed 8 -> 0, about
0.1 runner-min more per change). Dev 144, GLM-4.7, 3 passes, 0 fallbacks: **test recall 94.0%** (was 92.6%; target 95% not met), detection 95.7%,
false alarms 3.3%, category F1 0.864, risk within one 97.0%, $1.27 (`20261120-135124_openrouter-z-ai-glm-4.7.json`). ZAP misses
8 -> 0; access-test misses 24 -> 26 from model variance (keystone called `not_security` this run). Rules only: test recall
74.3 -> 80.6%, nothing else changed (`20261120-135105_none.json`).
Follow-up: new flag `checks.path_guard` (allowed / blocked paths, safe-path check, `..` segments on code lines) also triggers
the two-user test; fires on 6 dev path-guard CVE cases, no harmless one. Replayed on the GLM runs: test recall 96.8%
(**simulated; not yet a model run**, to be measured with the next larger change). Rules only: 83.3% (`20261120-150649_none.json`).
**Measured with the 2.5 run below:** 96.8% on the same 144 cases (target 95% met).
**Plan step 2.5 (20 Nov, known blind spots):** 14 new dev cases (dev 158): weak random tokens, token sent to another host on
redirect, security test switched off with `skip`, ordinary new route, new unused package (the last 3 relabelled decoy / low
by team decision 20 Nov: no advisory = low). New content rules (CSPRNG replaced
by a weak random, redirect header strip removed, security tests skipped), two prompt lines (a new route using the app's
existing checks is `security_neutral`; predictable session / reset tokens are high), new fact `deps.unused` for the model.
Dev 158, GLM-4.7, 3 passes, 0 fallbacks, on the final labels: **detection 96.7%, false alarms 3.5%, category F1 0.869,
risk within one 97.3%, test recall 96.4%**, same risk in all runs 93.0%, $1.40
(`20261120-161154_openrouter-z-ai-glm-4.7_relabelled.json`; raw file `..._161154_...json`). All 14 new cases right.
Rules only, dev 158: 68.3 / 0.0 / 0.802 / 82.9 / 84.1 (`20261120-180253_none.json`).
**Plan step 3.1 (20 Nov, merge check for JS / TS; Abdelrahman's step, team to review):** `merge_js.py` finds route-control
gaps in Express / Hono / Fastify / NestJS / Next.js and changed parameters of exported JS / TS functions. Fixed on the way:
the 19 Nov method rule hid a login check rolled out on GET routes vs a new DELETE route (MP02 / MP03 missed); now only a
write-only control (CSRF) vs a new read-only route is exempt. M3 planted pairs, rules only: structural 29/29, 0/25 clean
pairs flagged (`live_suite/results/20261120-182126_m3_none.json`); real flask / click / hono pairs 0/30 flagged
(`..._182137_...`); extra Juice Shop + dub history 0/30. No model, $0.
**Plan step 3.2 (20 Nov, Abdelrahman's step, team to review):** 36 more real pairs in the M3 `real` set (netbox, Netflix
dispatch, outline, linkwarden, hoppscotch, express; 66 in all): 0 findings on all 66, rules only
(`live_suite/results/20261120-183427_m3_none.json`). Only 15 of the 66 touch route files; Django `urls.py` routes are not read.
**Plan step 3.3 (20 Nov, Abdelrahman's step, team to review):** `reach` reads each advisory's fix commit (GitHub), finds the
changed functions and walks the installed version's code (PyPI / npm) back to the project's calls; "not affected" only
when that analysis is complete. `--model-adds-only` (CI): the model can add, never clear a review. M3 reach, rules only:
`unknown` projects 6/15 -> 0/15, advisories 147 -> 35; 0 reachable projects called safe; right verdict 13/15 (unchanged;
RC02 / RC09 now `reachable` instead of `unknown`). Files `live_suite/results/20261120-183858_m3_none.json` (before),
`..._190420_...` (after). Needs github.com, pypi.org / files.pythonhosted.org / registry.npmjs.org and api.osv.dev.
**Review fixes (20 Nov, after a code review of steps 2.2-3.3):** 9 bugs fixed with regression tests, 3 of them could give a false
"not affected" in `reach` (objects a package returns, deleted / moved files in a fix, changed lines compared against the
whole file); merge check: `api` routers, path-scoped `use`, TS generics, evidence file; `checks.access` now catches
authorize / requireLogin / hasAccess. Same summary numbers after (details in the plan's progress log).
**Whole-project review fixes (20 Nov, `Plan step: none`, security / CI; team to review):** 9 findings, all fixed with tests.
(1) The gate trusted any `result.json` in the downloaded artifacts, so a test job running the PR's code could forge another
test's pass: now only `change-intel-test-<id>/<id>/result.json` with the same id counts, two files for one id fail closed.
(2) A lone CR in an added line ended the hunk in `rules/check.py`, hiding the risky lines after it (floor medium -> none):
only CRLF is a line break now, and a stray line inside a hunk stays context. (3) Semgrep targets are passed as `./path`
(the reported `--exclude=*` file did not reproduce: Semgrep scans explicit targets anyway; kept as hardening). (4) In
on-disk mode a symlink (`docs/x -> ../.git/config`, or out of the repo) let `read_file` / `search_repo` send a token to the
model: symlinks are never followed and private files are checked on the real path (`change.private_path`). (5) depfix
accepted a model patch that changed `scripts.test`, pytest `addopts` or added a `conftest.py`: every changed manifest line
must now be the package's own, and `conftest.py` / `sitecustomize.py` / `*.pth` may not change. (6) In the nightly depfix
job a package's install script could read the model key from the engine's `/proc/<pid>/environ` (same user, and the
runner user has sudo): project commands now run as `change-intel-project` (no sudo) via `CHANGE_INTEL_PROJECT_USER`
(**not yet run on GitHub**). (7) When the engine failed, CI ran the baseline only; the fallback now runs every catalogue
test (CLAUDE.md section 8 item 5). (8) Direct mode dropped OpenRouter's exact cost: it is now kept (an estimate only when
a call reports none). (9) `model fallbacks` counted any error (a Semgrep timeout): now only runs where the model gave
no verdict. Also fixed: depfix's note lost the Python requirement in newer uv output (DF13). Rules-only dev unchanged
(`20261120-204010_none.json`); M3 depfix 65/65 MUST (`live_suite/results/20261120-204046_m3_none.json`).
Follow-up: the area classifier's changed-line reader (`agent._changed_lines`, off by default) also took `--x` lines for headers,
and `ln[:1] in "+-"` was true for empty lines (an empty string is in every string), so blank lines counted as changed
lines in 6 places (agent, facts, depfix, change, live suite): fixed with a test; rules-only dev unchanged.
**Plan step 3.4 (21 Nov, Abdelrahman's step, team to review):** `reach --all` also reads lockfiles (npm, yarn, pnpm, poetry,
uv, Pipfile; `lockfiles.py`) and lists transitive packages with their chain (`express > body-parser > qs`); for them only
`reachable` counts, everything else is `unknown`; same review rule (a lockfile-only PR that pulls in a vulnerable `qs` now
requires review). 7 real projects, live OSV: 188 vulnerable transitive packages listed vs 28 direct; chain known for 187.
**Plan step 4.1 (21 Nov, Abdelrahman's step, team to review):** whole-file reply mode: for files up to 300 lines `depfix` /
`mitigate` ask the model for each changed file whole and compute the diff (same guard and apply checks; cut-short replies are
never applied). GLM-4.7, 3 repeats, two runs, $0.07: depfix **39/39 twice** (was 38/39); model fixes git refused in mitigation
11 and 5 -> **0 and 0**; mitigation 11/15 and 12/15 (target 15/15 not met): 6 misses are MT04, a step 3.3 over-reach (`reach`
calls `yaml.safe_load` reachable through `yaml.load`'s `FullLoader` fallback, so the model rewrites safe code). Files
`live_suite/results/20261121-065947_...`, `..._070304_...`, `..._070839_...`, `..._071136_...`.
*MT04 fixed the same day:* the fix-commit walk is argument-aware for Python (a name used only in an `if P is None:` fallback
reaches only callers that leave P out; `Cls.method(...)` is not a module function of the same name). M3 reach rules only:
right 14/15 (was 13/15), 0 false "safe", only RC02 changed (`..._074651_m3_none`). **Mitigation 15/15 and 15/15** (GLM, 3
repeats, `..._080114_...`, `..._080705_...`): **step 4.1 targets met.** Rules-only dev unchanged. Step 4 cost about $0.10.
*Review the same day:* 5 ways the new argument-aware walk could still give a false "not affected" (a caller passing `None`,
its own None-default parameter, a local, `self.x` or a call result; a reassigned parameter; recursion through the module
name) and 4 whole-file details (no character cap, mixed line endings, trailing blank lines, `...rest,` taken for a cut) fixed
with 13 regression tests; M3 reach unchanged (14/15, 0 false "safe", `..._082714_m3_none`), rules-only dev unchanged.
**Plan step 5.1 (21 Nov, Abdelrahman's step, team to review, PR #23):** measured runtimes replace the estimates. New workflow
`measure tests` (each test without an app, 3 runs, on `ci/measure`'s sample project) plus the demo repo's PR runs for the 5 app
tests; `ci/measure/durations.py` -> `policy/measured_minutes.toml` (only `passed` / `findings` runs count). All 28 tests
measured. All tests: 82.6 estimated -> **12.2 measured runner-minutes** per change; rules-only dev saves 9.74 of 12.23 min
(**79.6%**, was 82.3% estimated). Small projects: large repositories scan longer.
**Plan step 5.2 (21 Nov, Ahmed Ibrahim's step, done at the user's request, team to review):** `not_needed_tests` labels on all
158 dev cases (`benchmark/not_needed.py`: file and area rules, debatable tests left out, never baseline or required; guide in
`benchmark/README.md`). New report line `unneeded tests run`, `score.py --rescore`. Rules only: 0.32 unneeded tests per case
(1.6%); GLM-4.7 (20 Nov run rescored): 0.49 per case (2.4%), 0.33 runner-min, mostly precaution two-user / deep Semgrep / full ZAP.
**Decisions (21 Nov, taken by Ahmed Tamer's session at his request; team can revisit):** (1) keep `dast_zap_baseline` for
`data_access` changes: needed ZAP scans missed 8 -> 0 on dev (test recall 92.6 -> 94.0%), ZAP on harmless runs 22 -> 33 of 153,
about 0.1 runner-min more per change; a passive scan sees what leaks in responses (errors, debug pages, cache headers on private
data). (2) The 62 holdout cases got `not_needed_tests` labels now (from patches and existing labels only; no holdout result
looked at), so the 17 Dec scoring has the measure; the validator now requires the label on every case.
**Nightly full scan (21 Nov, `Plan step: none`, CI; PR #26):** `ci/github/change-intel-nightly.yml` runs every catalogue test
once a night on the whole default branch (`matrix.py --all`; `ci/full_scan_base.py` gives the change-scoped tests an empty
base so every file and the whole history count; `ci/nightly_summary.py` fails on findings, errors or missing results).
`nightly = false` leaves out change-only tests (`sca_new_packages`: in the first trial it vetted every package of the repo
one by one, 40+ min). Trial on this repository: 27 tests in 3.5 min; 22 found our planted fixtures, 5 app tests skipped.
**M3 milestone, holdout scoring (21 Nov, moved from 17 Dec by team agreement, PR #29; `main` f882676; do not tune on it):** 62
holdout cases, GLM-4.7, 3 passes, 0 fallbacks: **detection 93.5%, false alarms 5.4%, category F1 0.748, risk within one 94.1%,
test recall 87.1%**, guard 100%, same risk in all runs 91.9%, 80.4% of test time saved, $0.27
(`benchmark/results/20261121-163840_openrouter-z-ai-glm-4.7.json`). Misses the targets on category F1 (0.80) and test recall (90%);
weakest on real CVE fixes (raised 87.5%, category F1 0.69, test recall 79.5%). Rules only: 38.7 / 0.0 / 0.649 / 72.6 / 71.4
(`..._163833_none.json`). Next holdout scoring: final, 31 Dec.
**Plan step 6 (21 Nov, added by plan change after the M3 scoring; designed on dev only):** 6.1 the prompt asks the model also
for the area an attacker gains (an auth check bypassed through parsing / paths is authentication / authorization too); 6.2 a
fix or weakening at high risk or more always adds the two-user access test (code, `guard.py`). GLM-4.7, dev 158, 3 passes, 0
fallbacks, $0.72: detection 96.0%, false alarms 2.9%, category F1 0.871 (was 0.866), risk within one 97.3%, **test recall
97.9%** (was 96.3%), unneeded tests 0.64 per case (was 0.49); CVE fixes: category F1 0.811 (0.804), test recall 96.5% (94.0%).
File `benchmark/results/20261121-step6_openrouter-z-ai-glm-4.7_3pass_rescored.json`. Unseen-data effect: final holdout, 31 Dec.
**Final holdout scoring (21 Nov, moved from 31 Dec by team agreement at management's request, PR #33; `main` 2d6325f with step 6;
the last one):** 62 cases, GLM-4.7, 3 passes, 0 fallbacks: **detection 93.5%, false alarms 3.2%, category F1 0.741, risk within one
95.2%, test recall 86.4%**, guard 100%, same risk in all runs 96.8%, 80.0% of test time saved, $0.26
(`benchmark/results/20261121-final-holdout_openrouter-z-ai-glm-4.7_3pass_rescored.json`). Step 6 did not carry over: vs M3 the same
day, test recall 87.1 -> 86.4% and category F1 0.748 -> 0.741 (within noise); false alarms 5.4 -> 3.2%, stability 91.9 -> 96.8%.
Targets met on the holdout: detection, false alarms, risk within one, guard; missed: category F1 (0.80), test recall (90%).
**Plan step 7 (22 Nov, at Ahmed Tamer's request):** 69 fresh cases from the live suite's commits (7.1), split by project into dev
(+39, dev now 197) and a sealed `holdout2` (30). 7.2 on dev: on the new-project cases category F1 0.710 / test recall 93.9% vs
0.874 / 97.2% on the old cases (the holdout gap reproduced); kept only `path-ci-review-controls` as hint unless alone; two prompt
lines tried and reverted (no clear gain). **7.3, `holdout2` once:** GLM-4.7, 3 passes, 0 fallbacks: detection 100%, false alarms 0%,
category F1 0.802, risk within one 97.8%, test recall 95.0%, guard 100% (all targets met; `benchmark/results/20261122-040252_...`).
Caveats: 30 cases, 6 harmless, no planted / decoy cases; the engine barely changed since the old holdout (0.741 / 86.4%), so the gap
between them is mostly the case sample; labels by the tuning session, to be reviewed by Ahmed Ibrahim. Report both holdouts.
**Plan step 8 (22 Nov, model choice, at Ahmed Tamer's request):** 9 hosted models of at most 350B compared on dev (197 cases;
details in the plan's progress log, files `benchmark/results/20261122-step8.1_*`). Best three, 3 passes, 0 fallbacks:
GLM-4.7 96.3 / 2.1 / 0.837 / 98.1 / 96.7, 8.7 s per change, $0.32 per pass; **Gemma-4-31B** 96.5 / 4.8 / 0.837 / 99.0 / 97.0,
2.5 s, $0.13; Qwen3.8-27B 94.5 / 3.2 / 0.839 / 97.6 / 96.4 (less stable). Gemma passed the feature pack (MUST 420/420, SHOULD
230/230) and the M3 depfix suite like GLM, but mitigations 13/15 (GLM 15/15). **Every CI default is now
`openrouter:google/gemma-4-31b-it`** (PR assessment and nightly depfix / mitigation, Ahmed Tamer's decision; 31B: the
whole project is within the 350B rule with no exception). No holdout is left, so the switch rests on dev and the feature pack. Category F1 is about 0.84 for every model.
**Plan step 9 (22 Nov, two models together, at Ahmed Tamer's request):** `--model A+B` runs both models on the same request in
parallel and merges their verdicts before the guard, adds-only (higher risk, stronger change type, union of areas and tests;
`src/change_intel/ensemble.py`). Gemma-4-31B + Qwen3.8-27B on dev, 197 cases, 3 passes, 0 fallbacks: **detection 97.8%, false
alarms 5.3%, category F1 0.849, risk within one 98.5%, test recall 98.8%** (Gemma alone 96.5 / 4.8 / 0.837 / 99.0 / 97.0);
same risk in all runs 90.9% (92.9%), $0.40 per pass, 3.2 s per change. **The CI assessment default is now the pair**
(`google/gemma-4-31b-it+qwen/qwen3.8-27b`, 58B in all); the nightly fixes use its first model. Dev only: no holdout is left.
The pair passed the feature pack, 3 repeats: MUST 420/420, SHOULD 230/230, 0 fallbacks (after a fix: the suites and the
depfix / mitigate / reach / check commands sent `a+b` to OpenRouter as one model id; `provider_for` now returns a `PairProvider`).
**Plan step 10 (22 Nov, code around the change):** the model can be shown the enclosing function of each changed block
(`context.py`, `agent.context_chars`; `benchmark/fetch_context.py` fetches the real files of 131 dev commit cases). Measured
with the pair, dev 197, 3 passes: category F1 0.845 vs 0.849 without, nothing else better, 34% more cost. **Off by default**
(`context_chars = 0`). The remaining area misses look like area-boundary calls, not missing code.
**Model switch scored on both holdouts (22 Nov, plan change at Ahmed Tamer's request; once, nothing tuned on it):**
Gemma-4-31B + Qwen3.8-27B, 3 passes, 0 fallbacks. **Holdout (62): detection 97.9%, false alarms 0.0%, category F1 0.791, risk
within one 100%, test recall 94.6%** (GLM-4.7 on 21 Nov: 93.5 / 3.2 / 0.741 / 95.2 / 86.4); every target met except category F1
(0.791 < 0.80). holdout2 (30): 95.8 / 0.0 / 0.812 / 100 / 95.0, all targets met. Files `benchmark/results/20261122-switch-holdout_*`.
**Plan step 11 (22 Nov, areas the models leave out):** `agent.focus_areas` asks one extra question about only the named areas
(answers must quote a changed line). With `crypto_secrets` + `logging_errors`, dev 197, 3 passes: category F1 0.801 (0.849
without): 6 of 29 misses recovered, 58 wrong areas added. **Off.** Area naming looks settled at about 0.85 on dev for these
models; the rest is where the labelling guide's area boundaries and the models disagree (for the benchmark lead to review).
**Plan step 12.2 / 12.4 (22 Nov, fix-commit risk):** default pair, dev 197, 3 passes each, 0 fallbacks, guard 100%. **12.2(b) kept:**
in `guard.py`, a `security_fix` backed by a firm `authentication` / `authorization` / `crypto_secrets` signal is at least `high`.
First run (rule on fixes and weakenings, $1.47): CVE fixes rated below their label 22.6% -> 14.3% within the run, 0 harmless runs
raised, detection 97.8%, false alarms 4.8%, category F1 0.843, test recall 98.7% (step 9.2: 97.8 / 5.3 / 0.849 / 98.8). The
weakening half raised 16 runs, 1 of them labelled high: narrowed to `security_fix` (same 14.3%, wrong raises 24 -> 9, planted
over-rating back to the no-rule level). **12.4 dropped:** the access test below high was added on 91 runs and needed on 4.
**12.2(a) dropped:** the prompt already stated the `high` exception for fixes (since 14 Nov); softening the all-caps "MOST SECURITY
FIX COMMITS ARE MEDIUM" line ($1.43) left the model's own under-rating at 23.7% (22.6% before). Files
`benchmark/results/20261122-step12.2b_...` and `..._step12.2a_...` (both carry `guard_notes` / `model_risk` per run).
**Plan step 12 finished (22 Nov, at Ahmed Tamer's request):** 12.1 sealed `holdout3` (76 cases, 38 new projects, advisories of
20-22 Nov 2026, labelled before any run; `benchmark/holdout3_selection.json`); 12.2 label check of the 93 dev fix commits (3 high
-> medium, 2 medium -> high, reasons in `label_review`); 12.3 borderline question measured and off (stability 90.4 -> 90.9%,
over-rating of CVE fixes 15.4 -> 36.6%); current-code dev reference: 97.5 / 4.8 / 0.846 / 99.0 / 98.5, same risk 90.4%.
**12.5 `holdout3` once, default pair, 3 passes: detection 88.2%, false alarms 0.0%, category F1 0.694, risk within one 93.4%,
test recall 88.2%, guard 100%**, CVE fixes below label 27.8%; rules only 8.3 / 0.0 / 0.169 / 51.3 / 25.6. 17 of 18 missed runs are
availability-only fixes (crash / memory) the models call not security; the guide labels every fix `medium` (team question).
**Plan step 13 (23 Nov, availability fixes, at Ahmed Tamer's request):** 13.1 labelling rule: a fix for a crash or resource use an
attacker's input can trigger is `input_handling` / `medium`; 13.2 66 fresh dev cases (dev now 263) and a sealed `holdout4` (62 cases,
32 new projects); 13.3 the prompt states the rule (dev, pair, 3 passes: new 66 cases detection 89.7 -> 95.2%, test recall 88.3 ->
96.9%; older 197 false alarms 4.8 -> 6.9%, test recall 98.5 -> 97.8%: the plan's bar missed by about 1 point, kept by Ahmed Tamer's
decision; files `benchmark/results/20261123-step13.3-*`). **13.4 `holdout4` once, default pair, 3 passes: detection 90.8%, false
alarms 4.5%, category F1 0.678, risk within one 94.6%, test recall 92.5%, guard 100%** (every target but category F1; availability
fixes raised 35 of 42 runs); rules only 0.0 / 4.5 / 0.103 / 48.4 / 28.9. No sealed set is left.
Qwen3-235B (`qwen/qwen3-235b-a22b-2507`) was tried on dev and dropped: 29 of 107 cases fell back to the
rules (27 never called `submit_assessment`, 2 hit the step limit), so its scores are not a model measurement.

**Management demo rehearsal (24 Nov, `Plan step: none (demo)`):** new public demo repository `BRHM1/change-intel-demo`
(`setup_demo_repo.py --vendor-engine --m3`, `main` 3b89e37, default pair). All 8 PRs on GitHub as intended: #1 none (fast
path), #3 high with the two-user test failing 4 of 11 checks (IDOR), #6 critical with pyyaml reachable at `app.py:182`, #8
blocked by the merge check next to #7 (plus an unplanted finding: #6's import route vs #7). Model cost $0.012 for 8
assessments. Nightly workflows disabled until demo day. Guide: `docs/archive/management-demo.md`.
**Management decision (after the 24 Nov demo):** green light for the agent's idea and how it works; refinements to come
later. Management did not like how the agent plugs into a pipeline today (672-line workflow copied into each repository,
our own scanners, GitHub only). Proposed answer, for the team to agree (1 Dec, `Plan step: none (design)`):
[docs/decision-maker-integration.md](docs/decision-maker-integration.md), section 8 item 6.

**Engine container image (25 Nov, `Plan step: none (packaging / CI)`; team to review):** `change-intel/Dockerfile` builds
the engine (about 250 MB, non-root, base images pinned by digest; `--target full` adds the pinned scanners, about 1.3 GB).
The PR pipeline takes a new `engine-image` input (digest-pinned only): every job copies `ci/`, `policy/`, `rules/`, `src/`
out of the image instead of checking out the engine, and assess / merge-check / reach run inside it via `--engine-cmd`,
same-path mounts, `TMPDIR` on `$RUNNER_TEMP` (without it the merge check's temp report is lost), model keys to the assess
container only. `.github/workflows/engine-image.yml` builds, tests and scans on PRs; on main / `v*` tags it pushes to
`ghcr.io/<owner>/change-intel`, signs with cosign (keyless) and attaches a CycloneDX SBOM; cosign 3.1.4 pinned in
`ci/tools.lock.toml`. Checked on a Linux same-path set-up with the demo PRs: #3 / #8 vs #7 / #6 give the demo's results.
**On GitHub (25 Nov):** second management demo `BRHM1/change-intel-demo-image` (`setup_demo_repo.py --engine-image`, image
`ghcr.io/brhm1/change-intel@sha256:163fdb63…` from this branch, pushed by hand, public; same 8 PR diffs, no engine folder,
same members invited): #1 / #3 / #5 / #7 identical to the original demo, deterministic results identical on all 8; #4 / #6 /
#8 differ by model run-to-run variation; #2 / #4 / #6 image scan finds the new CVE-2026-124851 (libzstd1). Fixed on the
way: `README.md` was not copied out of the image (`uv run --project` test helpers failed). Default unchanged (checkout).
Guide: `docs/engine-image.md`.

**Client integration and plan step 14 (2 Dec):** after the 24 Nov demo, management approved the agent but not how it plugs
into a pipeline. Answer (`docs/decision-maker-integration.md`, PR #50): the agent decides which of the **client's own** security
jobs run on a PR and ships no scanners. Packaging (`Plan step: none (packaging / CI)`, PRs #49, #52 / #53): the engine image
is published and signed in its own job; `ci/client_catalogue.py` (the client's `.change-intel/catalogue.toml`, read from the
base branch), `ci/decide.py`, `ci/client_gate.py` (reads SARIF / JUnit / job results, fails closed) and the GitHub adapter
`ci/github/client-pipeline-example.yml`. **Plan step 14** (choosing among the client's jobs: 14.1 tool knowledge base, 14.2 dev
replay, 14.3 advisory replay on real history, 14.4 enforcement) was added by PR #51 and **agreed by the team on 2 Dec**. Until
14.4, `decide` runs in advisory mode: every client job runs.
**Engine image published, release v0.1.0 (2 Dec, `Plan step: none (packaging / CI)`):** the first publish runs on `main` failed:
`install_tools.py` read `policy/tests.toml`, which the publish job's sparse checkout lacks (fixed, PR #55), then cosign signed the
local name `change-intel@sha256:...` from `docker load` and looked for it on Docker Hub (now signs the pushed ghcr.io digest,
PR #56). The package `ghcr.io/ahmedtamermahmoud/change-intel` was made public (new ghcr.io packages start private). Tag
`v0.1.0` (`main` b56915b): `ghcr.io/ahmedtamermahmoud/change-intel@sha256:0929bcaa33e5d3519318ddcf40b8574ba506d074d1e3f428da4fdcbd607383b7`,
cosign signature (identity `refs/tags/v0.1.0`) and CycloneDX SBOM attestation attached; pinned in
`ci/github/client-pipeline-example.yml` and listed under "Releases" in `docs/engine-image.md` (PR #58). Pin releases, not
`main` (new digest on every merge). An unsigned image from the failed run (`sha-d665a677f9e5`) is still in the registry: do not use it.
**Client demo on GitHub (2 Dec, `Plan step: none (demo)`):** public repo `abdelrahman-eladwy/change-intel-client-demo`, built by
`setup_demo_repo.py --client --engine-image <digest>` (PR #57; `demo/client/`): the Notes app with the client's own jobs (the
app's tests, Gitleaks 8.30.1, Bandit 1.9.4, OSV-Scanner 2.7.0, pinned) and change-intel's `decide` / `human-review` / `gate`,
`security-review` environment, branch protection on `change-intel gate`. `main` starts on Flask 3.1.3 / Werkzeug 3.1.9 /
MarkupSafe 3.0.4 (OSV now lists advisories for 3.1.2 / 3.1.8, which would fail every PR). First end-to-end run of the client
integration, default pair (rules only gave the same except 06: medium, no review): 01 benign none and 05 new route low, gates
pass; 03 authz removal high (decorator removed `app.py:162`, owner check `app.py:165`), review required, the app's own tests
fail; 06 YAML import **critical** (models: `yaml.load` with `FullLoader` on the request body `app.py:182`, PyYAML 5.3.1
advisories), review required, Bandit B506 + 2 OSV findings fail the gate. 03 / 06 wait for a reviewer other than the PRs'
author (only one account in the repo so far). Moved to v0.1.0 the same day; 01 re-run on it: every job passed. Cost about $0.01.
**Client gate counts only new findings, release v0.2.0 (3 Dec, `Plan step: none (CI)`, PRs #60, #61):** the gate failed a PR on
every finding in a result file, including those already on the default branch. New `settings.findings = "new"` (or per job;
SARIF only; default `"all"`): a finding counts when one of its locations (location, related location, code-flow step) is in a
file the PR changed, on a changed line or with no line; whatever cannot be placed counts, and with no diff every finding
counts. `decide` saves the merge commit's diff (`github.sha^1..github.sha`, the tree the jobs scan) and the gate reads it
(`client_gate.py --diff`); a job that failed on old findings only passes. Limit: a finding the PR causes on a line it did not
touch is treated as old (a full scan of the default branch must catch those). Release v0.2.0 (`main` 2987bd0):
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:85ea06b0775b829a4cc491761148411c7af31a1b9749318533b9b616236326f4`, signed,
SBOM attached; pinned in the example and the docs. Client demo moved to v0.2.0 with `findings = "new"` and its 4 PRs re-run:
01 and 05 gates pass ("0 new of 0" for each SARIF job); 03 and 06 wait for a reviewer as before; 06's real artifacts through
the gate: Bandit B506 "1 new of 1", OSV "2 new of 2", so it fails even after approval. No demo PR shows "old findings only"
yet: the demo's `main` has no findings.
**Plan step 14.1, tool knowledge base (3 Dec; Ahmed Ibrahim's step, done at Abdelrahman's request; benchmark lead to review):**
`policy/tool_profiles.toml`, 27 profiles (SAST 8, SCA 5, secrets 2, IaC 4, container 4, DAST 3, CI 1): result format,
categories, `min_risk`, triggers and the `policy/tests.toml` tests each tool stands in for, every mapping with a reason from
the tool's docs; written from documentation, nothing scored, $0. Not coverable by any profile: the two-user harness tests,
`sca_new_packages`, `sast_semgrep_logging`. `ci/tool_profiles.py` validates it; client catalogue jobs can use
`profile = "<id>"`. Advisory mode unchanged.
**Plan step 14.2, client selection replayed on dev (3 Dec, started before the 14.1 review at Abdelrahman's request; $0):** sample
client catalogue fixed first (`benchmark/client_sample_catalogue.toml`: Gitleaks + Semgrep baseline, Fortify, Snyk, Trivy image, ZAP,
Checkov, zizmor, all from profiles); rule `ci/decide.py` `choose` (decide reports it as `would_run`, still advisory); replay
`benchmark/replay_step14.py` on the saved dev 263 runs. Default pair: client recall 99.2% vs ours 98.0% on the same 636 coverable
required tests, unneeded jobs per case 0.13 (ours 0.72 tests), guard 100%; rules only 80.7 vs 57.5%. **Targets met.** The rule chose
what ours chose on every coverable test; the lead is Semgrep in this client's baseline. Gap: the two-user access test (required in 174
of 789 runs) has no off-the-shelf stand-in. File `benchmark/results/20261203-step14.2_client-replay.json`.
**Plan step 14.3, advisory replay on real history (3 Dec, $0.33):** last 50 merged PRs of pypi/warehouse, google/osv-scanner and
anchore/syft, client catalogues from 14.1 profiles (CodeQL per language, zizmor, OSV-Scanner), rules fixed before any run
(`benchmark/step14_3/README.md`). The default pair would skip 384 of 450 optional job runs (rules only 400). **1 skipped job found
something** (both models): zizmor on osv-scanner #3276, a Go refactor; the failure is on a workflow the PR did not change, so it was
already on the base branch. Weak signal: CodeQL found nothing new on any of the 150 PRs. File
`benchmark/results/20261203-step14.3_advisory-replay.json`. Next: 14.4, enforcement, a team decision on this report.

**Gate diff reader fix, release v0.2.1 (3 Dec, `Plan step: none (CI security fix)`, PR #67):** found in a review of the
day's code: with `findings = "new"`, an added line such as `++ b/x` (or one with a form feed / U+2028 before `+++ b/x`) was read
as a diff header, so the PR's later changed lines moved to a fake file and their findings counted as old (gate fail open).
Hunk bodies are now consumed by their header's counts, lines end at LF only; 7 regression tests. Release v0.2.1 (`main` 9b35f6e):
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:439511e42029ea7b282585778e8da8d13ee68808636bc390e7cbc8d90b54356e`, signed; pinned in the example and docs.
Do not use v0.2.0 with `findings = "new"`. Client demo moved to v0.2.1 the same day, its 4 PRs re-run with the same results
as on v0.2.0: 01 and 05 gates pass ("0 new of 0" for each SARIF job); 03 (own tests fail) and 06 (Bandit "1 new of 1", OSV
"2 new of 2", checked locally with its artifacts) wait for a reviewer other than the PRs' author.

**`change-intel init` for GitHub (3 Dec, `Plan step: none (packaging)`):** `ci/client_init.py` drafts the client catalogue
from a repository's workflows (tools found by their `uses:` actions, `run:` commands and images, matched to knowledge-base
profiles; the SARIF file each job already writes; `findings = "new"`; a suggested baseline) and wires one workflow: `needs:
decide` and the run condition per tool job, the upload step for SARIF jobs, the `decide` / `human-review` / `gate` jobs with the
pinned image. Dry run by default, `--write` to write. Read as text (the image has no YAML library); 20 tests re-parse the
output with PyYAML. On the real workflows of pypi/warehouse, google/osv-scanner and anchore/syft: all 11 patched workflows
valid and wired; the first version took a job for OSV-Scanner when its `if:` named the repository (now only what a job runs
counts). Limits: one workflow per run, `needs` cannot cross workflows; matrix / reusable / no-SARIF jobs count by job result.

**Gate fingerprints (3 Dec, `Plan step: none (CI security)`):** found while hardening the client integration: a client
job that runs the PR's code (the app's tests) can take the run's artifact token from the runner and delete and re-upload
any artifact of the run, so a forged `change-intel-decision` (risk none, an empty diff) or a clean SARIF passed the
gate. Job outputs cannot be changed by another job: `decide` now outputs `handover` (SHA-256 of `assessment.json` and
`changes.diff`), each job with a result file outputs `result-sha256`, and the gate (`--require-fingerprints`) trusts a
file only when it matches. Example workflow, demo jobs and `change-intel init` emit them; 14 new tests (one runs the
real bash step). Released in v0.2.2 (below); the v0.2.1 gate does not know the flag.

**Release v0.2.2 (3 Dec, `Plan step: none (packaging / CI)`, PR #72):** `main` b344a28 (gate fingerprints and
`change-intel init`): `ghcr.io/ahmedtamermahmoud/change-intel@sha256:02cfd668e62e73b44391da53a69f148883a97ae4910a0eef16fbd08a62e818b1`,
signed; pinned in the example and docs. From the merge of #71 until this pin, `main`'s example passed
`--require-fingerprints` to the v0.2.1 gate, which rejects it: a copy taken then fails every gate run. A release's tag
and the `ci/` inside its image still pin the release before it, so take the example and run `change-intel init` from
`main` (docs/engine-image.md, "Releases"). The client demo moved to it the same day (below).

**Client demo moved to v0.2.2, #2 reverted (3 Dec, `Plan step: none (demo)`, PR #73):** the demo's workflow regenerated
with `setup_demo_repo.py --client` (fingerprint steps in `decide`, Gitleaks, Bandit and OSV-Scanner; `--require-fingerprints`
on the gate) and the generator's README, demo `main` d50b8f1. #1, #3 and #2 (03, the authz removal) had been merged from the
owner's account at 11:31-11:33 UTC, #2 by an admin override while its gate still waited for a reviewer (its own tests failing):
branch protection allows that (`enforce_admins` off). With 03 on `main` the app's own test failed on every PR (another user's
DELETE of a note gave 204, not 404), so no PR could pass the gate. #2 reverted on `main` (fc619f8, pushed directly: a revert PR
would also wait for a second reviewer), its waiting run cancelled, #4 (06) re-run (run 47109483820): critical, tests pass,
every fingerprint step passes, Bandit and OSV-Scanner fail on their findings, human-review waits. The v0.2.2 gate on that run's
files (fingerprints recomputed from them, standing in for the job outputs): Bandit "1 new of 1", OSV "2 new of 2", review
required; a clean `bandit.sarif` swapped in -> "untrusted result"; `assessment.json` rewritten to `risk_level` none -> not
trusted, fails closed. On GitHub the gate runs once #4's review is resolved. Docs: the gate must bind administrators too
(docs/decision-maker-integration.md section 7, the example's header, `change-intel init`'s report); in the demo, turn that
on together with the second reviewer.

**Merge check and dependency check in the client pipeline, release v0.2.3 (3 Dec, `Plan step: none (packaging / CI)`,
roadmap items M6 / D4, PRs #75 and #76):** the gate reads change-intel's own check reports (`client_gate.py --check
JOB=PATH`): the check job must succeed and its report match the job's `result-sha256`, else fail; a report with
`review_required` makes human-review required. The example workflow, `change-intel init` and the client demo generator
add two jobs from the engine image, rules only, on every PR (advisory mode, no selection): `change-intel-merge`
(`ci/run_merge.py` against the base branch now and up to 10 other open PRs; `pull-requests: read`) and `change-intel-deps`
(`ci/run_deps.py`, `reach --all`); their review rules are the old pipeline's, unchanged. Release v0.2.3 (`main` bd5c51f):
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:42e96bfe68eee716b87adb91649e42412381612cae8dd0f8a784b3d7782655a4`, signed;
pinned in the example and docs. Checked locally (no Docker: the engine from the venv) on a throw-away repo where `main`
removed `check_owner` and the PR still calls it: merge check `[critical] removed_symbol_used`; the gate with the example's
fingerprint steps fails without review, passes with it, and rejects a clean `merge.json` swapped in. Not yet run on GitHub.

**Mirrors and offline mode for the dependency check (3 Dec, `Plan step: none (packaging)`, roadmap item D3, PR #77):** environment
variables point OSV, PyPI, npm and GitHub at a client's mirrors (`sources.py`), and `CHANGE_INTEL_ADVISORY_PACK` answers
OSV's questions from an offline pack (`change-intel advisory-pack build | verify`: OSV's per-ecosystem exports, an index,
a manifest with SHA-256s; a damaged pack is `lookup_failed`). The verdict rules are unchanged; the pack's age and the
non-default sources (credentials hidden) are in `reach`'s notes and the PR comment. A real pack (PyPI + npm, 270 MB,
built in 21 s) matched the live API on 56 of 57 package versions (the other a pre-release pin, where the pack errs
towards advisories), 0.19 s vs 53.5 s; a fully offline run gave the online answer (PyYAML `reachable`, review). An age
limit needs a plan step. Docs: `docs/m3-merge-check-and-depfix.md` section 3.

**Day summary, 3 Dec 2026 (PRs #60-#77, about $0.33 of model cost):** the client gate counts only the findings a PR
introduced (`findings = "new"`, #60) and release **v0.2.0** of the engine image is signed and pinned (#61); CLAUDE.md caught up
(#62). Plan step 14 went from agreed to ready for the team's decision in one day: **14.1** tool knowledge base, 27 profiles (#63,
merged before Ahmed Ibrahim's review); **14.2** dev replay, targets met (client recall 99.2% vs ours 98.0%, #64); **14.3** advisory
replay on 150 real PRs of 3 public projects, the pair would skip 384 of 450 optional job runs and 1 skipped job found something,
a finding already on the base branch (#65; weak signal: CodeQL and OSV-Scanner found nothing new on any of the 150 PRs). Advisory
mode unchanged: `decide` still runs every client job until the team takes 14.4. Later the same day: a fail-open bug in
the gate's diff reader fixed and release **v0.2.1** (#67, #68), the client demo moved to it (#69), `change-intel init`
for GitHub (#70), gate fingerprints against replaced artifacts (#71) and release **v0.2.2** (#72); the client demo moved
to it and an admin-merged authz removal reverted there; the gate must bind administrators too (#73); change-intel's merge
and dependency checks became client-pipeline jobs the gate reads, release **v0.2.3** (#75, #76); the
dependency check can use a client's mirrors or an offline advisory pack (#77).

**Merge-check job fails with no other open PR (4 Dec, `Plan step: none (CI fix)`):** first GitHub run of the v0.2.3 checks,
client demo PR #5 (the YAML import reopened after #4, merged before review, was reverted on the demo's `main`): the
`change-intel-merge` job failed in its "fetch the other open pull requests" step, because with no other open PR
`grep -vx "$PR_NUMBER"` selects nothing, exits 1 and `pipefail` ends the step (no open PR at all: the same in `grep -E`). The
gate failed closed on it (no report). The old PR pipeline (`ci/github/change-intel.yml`) had the same step; the first demo always
had other open PRs. One `awk` now filters and limits (no `head`, so no SIGPIPE race); a test runs the real step of both
workflows with a fake `gh` / `git` (fails on the old step in the 4 no-other-PR cases). Workflow text only: no new image; the
`change-intel init` inside v0.2.3 still emits the old step, so take it from `main`.

**Mirrors and offline pack in the client pipeline (4 Dec, `Plan step: none (packaging)`, roadmap D3):** the example's
`change-intel-deps` job (and `change-intel init`, which copies it) reads `CHANGE_INTEL_OSV_URL` / `_PYPI_URL` /
`_NPM_REGISTRY` / `_GITHUB_URL` from a secret or else a variable of that name, and `CHANGE_INTEL_ADVISORY_PACK` from a
variable; they reach the container with `docker run -e NAME` (never on the command line), only this job sees them. The
pack folder (self-hosted runner) is mounted read-only; a relative path, a missing folder or one without `manifest.json`
fails the job and so the gate (no silent fall back to the internet). Needs an image with #77's engine: on v0.2.3 the
variables would be ignored, so this wiring ships with the v0.2.4 pin (PR #80). Tests run the real step with fake
`git` / `docker`. Not yet run on GitHub or on a self-hosted runner.
**Release v0.2.4 (4 Dec, `Plan step: none (packaging)`):** `main` 228c261 (#77 mirrors and offline pack, #79 fetch-step
fix): `ghcr.io/ahmedtamermahmoud/change-intel@sha256:92e45c9fa28c0ddc7e39803da75f0fd72e6d318fa9ae2acbdf781fd2f40415ed`,
signed; pinned in the example and docs (PR #80). Its `ci/` still has the old fetch step: run `change-intel init` from `main`.
**Weekly offline advisory pack (4 Dec, `Plan step: none (packaging)`, roadmap D3 challenge "we must refresh the pack"):**
`.github/workflows/advisory-pack.yml` builds the pack every Monday with the engine of that commit, checks hashes and known
answers, and publishes `ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack:<YYYYMMDD>` / `:latest` (`FROM scratch`, only
`/pack`), cosign-signed by that workflow on `main`; PRs build and check without publishing. Client side:
`ci/pull_advisory_pack.py` verifies the signature on the digest, copies `/pack` out, checks it with the pinned engine,
refuses an older pack and swaps the folder in (docs/m3-merge-check-and-depfix.md section 3). 13 tests with a fake
docker / cosign; known-answer check run on the 3 Dec pack. Not yet run on GitHub: the first publish creates a new ghcr.io
package, private until made public (as the image was on 2 Dec).
**First advisory pack published (4-5 Dec, `Plan step: none (packaging)`):** manual run on `main` (run 47305229810):
`ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack:20261204` / `:latest` =
`@sha256:f462cdea66d3b0f8bc80f85fd2be8981d5533e3c082c92e8e9716e319d969d3f` (PyPI 27,168 + npm 233,645 advisories, one
207 MB layer), cosign signature tag present; made public by Ahmed Tamer on 5 Dec (anonymous pulls work). Checked here from
the registry, logged out: the layer matches its digest, holds only `pack/` (5 files), `advisory-pack verify` passes every
hash, known answers right (PyYAML 5.3.1: 2 advisories, lodash 4.17.15: 5, an unknown package: 0); the signature itself is
checked by the next workflow run (no Windows cosign here). The publish job
now also pulls its own image back, logged out, with `ci/pull_advisory_pack.py` and the engine the client example pins
(signature, every file's hash, the swap), so each weekly run proves what a client gets; a package left private fails it.
First run of that check (5 Dec, run 47508539920, pack `20261205` = `@sha256:7d03a320...` published and signed): the
anonymous pull and `cosign verify` passed, then `docker cp` failed because the destination's parent folder did not exist on
a fresh runner; `ci/pull_advisory_pack.py` now creates it (regression test).
After the fix (PR #83), run 47509681120 on `main` ac9a1c6 passed end to end: pack built 5 Dec 10:30 UTC
(`@sha256:5bfca441d9bde264d8532216ee652a86ed7a357a33b94a5a6f639e7bf79f294b`), pulled back logged out, signature verified,
every file checked by the pinned v0.2.4 engine, folder swapped. Roadmap D3 done.

**Days summary, 4-5 Dec 2026 (PRs #79-#83, $0 of model cost):** the first GitHub run of the v0.2.3 checks (client demo PR #5,
the YAML import reopened) found the merge-check job failing when no other PR is open (#79); with it fixed, the dependency check
asked for review (pyyaml 5.3.1 reachable) and the merge check found no conflict. The example's dependency job takes the
client's mirrors and an offline pack (#80), release **v0.2.4**; the pack is built, checked, signed and published every week
and the publish job proves it by pulling it back as a client (#81-#83). Handover for whoever continues:
[docs/archive/handover-2026-12-05.md](docs/archive/handover-2026-12-05.md).

**Client pipeline tools around the gate, release v0.2.5 (6-7 Dec, PRs #85-#92, all `Plan step: none`, $0 of model cost):**
none changes a rule, prompt, catalogue or verdict. One PR comment updated in place (`ci/client_comment.py`, #86; shows only
files the gate trusts); `change-intel doctor` for a repository's settings (`ci/client_doctor.py`, #87: gate required, no
admin bypass, reviewers, catalogue, workflow pins, CODEOWNERS, model key, pack age); the nightly full scan of every catalogue
job, fail closed (`ci/client_nightly.py` + `ci/github/client-nightly-example.yml`, #88); the advisory-mode report from past
PR runs, evidence for 14.4 (`ci/advisory_report.py`, #90); the client's own model server (`CHANGE_INTEL_MODEL` /
`CHANGE_INTEL_MODEL_URL`, #89; another model is not measured); the GitLab CI adapter (`ci/gitlab_client.py` +
`ci/gitlab/client-pipeline-example.yml`, #92: decide in `.pre`, gate in `.post`, MR approvals as the review; tested only
against a fake GitLab API). Report and setup guide updated for the client design (#85), status page
`docs/archive/tool-improvements-status.md` (#91). **Review on 7 Dec found and fixed:** the comment step's `| head -n 1` under
`pipefail` (the #79 SIGPIPE pattern) and a mode line that would claim "every job runs" after 14.4 (#86); the doctor called
admin bypass "ok" when it could not read it, and its CODEOWNERS check was a prefix match (#87); the advisory report matched
jobs by display name, not key, and counted unreadable or unfinished results as clean, so it under-counted misses (#90); the
GitLab token is readable by the MR's own jobs (now stated; the example writes no note by default, since with `api` scope a
note could be rewritten to claim the gate passed), and it was sent after an https -> http redirect (#92). All merged with
every check green; `ci/tests` + `demo/tests` 645 passed on the combined `main`. Release **v0.2.5** (`main` ba28f3c):
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:8182fde2ca122863485a7c90b6a253a8f2d133b05fd88b8f020a1c8a68d3322e`, signed
(signature tag in the registry; `cosign verify` itself not run here: no Windows cosign); pinned in the GitHub, nightly and
GitLab examples, the docs and the demo README. On v0.2.4 the comment job posts nothing and the nightly summary and GitLab gate
fail. Not yet run on GitLab: the GitLab adapter.
**First GitHub runs of the v0.2.5 tools (7 Dec, `Plan step: none (demo)`, $0 of model cost):** the client demo moved to v0.2.5
(`setup_demo_repo.py --client --engine-image <v0.2.5>`, demo `main` 7c13d2f, pushed directly). *PR comment:* demo PR #5 (the YAML
import) re-run on v0.2.5 (run 47778411125): one comment, updated in place: critical, review required, pyyaml 5.3.1 reachable at
`app.py:191`, no merge conflict; Bandit and OSV fail on their findings as intended, human-review waits. *Doctor* (first real
run, `ci/client_doctor.py --repo abdelrahman-eladwy/change-intel-client-demo`, exit 1): 1 fail, admin bypass (`enforce_admins`
off); 4 warnings: `security-review` has one reviewer, self-review allowed, admins can skip the environment's reviewers, no
CODEOWNERS; ok: gate required, catalogue, workflow pin, model key. Each finding checked against the GitHub API: all right (the
demo's known gaps). On a Windows console its icons print as `?` (encoding only). *Nightly scan:* the demo's four catalogue jobs
(tests, Gitleaks, Bandit, OSV-Scanner, same scan steps as the PR workflow) + the v0.2.5 summary as
`.github/workflows/security-nightly.yml` (demo `main` 8fe0c65), started by hand (run 47823613622): every job passed, three
fingerprinted SARIF files read and trusted, "nothing found" (right: the demo's `main` is clean). Only the clean case has run on
GitHub; a red night (findings, a missing result) is covered by the local tests only.
*Red night on GitHub, release v0.2.6 (7 Dec):* the nightly started by hand on a throwaway demo branch with one planted
`eval()` (run 47828795328, branch deleted after): Bandit failed, the summary failed the run ("1 need a look"), but showed only a
count. The summary now lists each SARIF finding (rule, level, file:line, message; at most 20 per job, escaped; PR #95). Release
**v0.2.6** (`main` d56a9ea): `ghcr.io/ahmedtamermahmoud/change-intel@sha256:4c0336b01af7f80c8e1dd1574522f46c7e3bfa62e59438ed286633cbefd9661e`,
signed (signature tag in the registry); pinned in the GitHub, nightly and GitLab examples, the docs and the demo README.
**Client demo moved to v0.2.6 (8 Dec, `Plan step: none (demo)`):** both demo workflows re-pinned (demo `main` a1878cc, pushed
directly; `security.yml` is the generator's v0.2.6 output, only the pin changed). Nightly on `main` (run 48009452134): nothing
found. Nightly on a throwaway branch with the planted `eval()` (run 48009457355, branch deleted after): red, and the summary
now lists the finding: `B307` · `nightly_probe.py:5` · Bandit's message (Bandit's SARIF gives no level). A missing or replaced
result is still covered by the local tests only. Demo PR #5 re-run with an empty commit (run 48009494958): as on v0.2.5
(critical, review required, pyyaml 5.3.1 reachable at `app.py:191`, no merge conflict; tests and Gitleaks pass, Bandit and OSV
fail as intended; the PR comment updated in place); human-review waits; the v0.2.5 run was cancelled by the workflow's
`cancel-in-progress`. One model assessment (decide).

**Client demo rehearsed on local models (7 Dec, `Plan step: none (demo rehearsal)`, $0):** the 4 client demo changes through
assess, decide, tests, Bandit, the dependency check, the gate and the comment on one PC (RTX 2060 6 GB) with Ollama, no
OpenRouter (`demo/client/run_local.sh`). Gemma 4 26B-A4B (`gemma4:26b-a4b-it-qat`) matched the paid pair on all 4 (06 critical),
75-150 s per change; qwen3:8b (9-18 s) and gpt-oss:20b (63-126 s) rated 06 medium. The gate blocked 06 under every model (Bandit
+ dependency check). One pass, a smoke test, not a benchmark; the CI default is unchanged. Details:
[docs/archive/local-model-demo-trial.md](docs/archive/local-model-demo-trial.md).

**Semgrep in the image, release v0.2.7, plan steps 16-17 (9-10 Dec, PRs #99, #103, #104 and this branch):** v0.1.0-v0.2.6 skipped the
48 AST rules silently in client pipelines (no Semgrep in the image); v0.2.7 (`main` 594d163,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:b1938590de5d0ee280f0c6444fd0ce3d6b858b807aaf914693a656e051dc2427`, signed, 814 MB,
one accepted HIGH in Semgrep's bundled `mcp`) includes it and is pinned. Steps 16-17 agreed 9 Dec (PR #103); 16.2 (a text hit its
AST twin did not confirm stops setting the floor) ships off (`ast_pairing = false`): it never triggered on dev. 16.1 / 16.3 (AST
rules on the head file, six twins) and 17.2 (`manual_pentest` advice, PR comment section) done. Dev 263, rules only: 43.2 -> 43.8%
detection, F1 0.612 -> 0.616, 0% false alarms. Default pair, 3 passes: 97.4 / 6.9 / 0.805 / 97.3 / 97.3 (step 13.3: 97.2 / 6.5 /
0.810 / 97.3 / 97.6), every measure within 1 point, $1.35. Next in step 17: 17.1 labels and 17.5 `holdout5` (Ahmed Ibrahim), 17.3, 17.4.

**Outside review and plan step 18 (12 Dec):** GPT-6.3 Astra reviewed the docs and code ($2.97); 7 bugs it found fixed in PR #105
(repair retries showed the model an empty previous answer, `check` on a pair asked only the first model, a client-gate KeyError, a
misleading no-signal explanation, a missing Qwen price, version 0.1.0 -> 0.2.8, the pack's date without a zone). Its main finding:
every model request started with `Change <case id>`, and benchmark case names name the answer. Step 18 removes the id from all model
input (PR #107 plan, this branch code). **New dev reference, default pair, 3 passes: 94.1 / 6.9 / 0.800 / 95.7 / 95.0**, same risk
94.3% (with the name, step 16: 97.4 / 6.9 / 0.805 / 97.3 / 97.3): CVE fixes raised 96.5 -> 92.3%, 8 risky cases lower, none
higher. All earlier model numbers, holdouts included, were measured with the name shown. Rule change (PR #108): a quick exploratory
run may use 1 pass; decisions, references and holdouts keep 3.

**Release v0.2.8 (12 Dec, `Plan step: none (packaging)`):** `main` 8973e79,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:4a48e5fd7765d5dc5a78ff3f961a2ff2cb95a5c3d0281ff558a87f740460a3c3`, signed (signature tag in
the registry); pinned in the GitHub, nightly and GitLab examples, the docs and the demo README. Holds steps 16-17, step 18 (no case id
to the model), the 12 Dec review fixes, and no global git trust in the image (PR #111: run as the checkout's owner, or trust the one
path; a GitLab pipeline copied before 12 Dec needs the new `before_script` line). Publishing now only from `main` and `v*` tags.

**Release v0.2.9 (13 Dec, `Plan step: none (packaging)`, PRs #113, #114):** `main` f6407c8,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:5a5e58b66848a39407a800c057ea947829ac1553ffc4eb50868f46d99f34eced`, signed; pinned in the examples, docs and demo README. Refreshed base
image + `apt-get upgrade`: the 9 fixable Debian HIGH of v0.2.8 are gone; the image build now fails on any fixable HIGH /
CRITICAL not accepted in `change-intel/.trivyignore.yaml` (reason, owner, end date each; one entry: the `mcp` package Semgrep
bundles, until 31 Jan 2027).

**Plan step 17.1, pentest labels (10 Dec, Ahmed Ibrahim's step; benchmark lead to review; $0):** every dev case (263) has a
`[labels.pentest]` table (level, rule, files); guide in `benchmark/README.md`, required by `validate.py`. 94 required, 10
consider, 159 none; required on 93 of 176 risky cases and 1 of 87 harmless. Open questions in the plan's progress log.
**Plan step 17.5, sealed `holdout5` (10 Dec, Ahmed Ibrahim's step; benchmark lead to review the labels; $0):** 56 cases from 28
projects used nowhere else (28 fixes, 7 reversed, 21 harmless), advisories of 24 Nov - 9 Dec 2026, chosen by a rule fixed first
(`benchmark/holdout5_selection.json`), labelled with `pentest`. **Never run the engine on it before step 17.6, which scores it once.**

**Plan step 17 done (13 Dec, PRs #106 / #117 and this branch):** 17.1 pentest labels on dev and 17.5 sealed `holdout5` (56 cases)
by BRHM1's session; 17.2 report lines and two triage changes (fact-only rules point at a changed non-code file; R1 from risk low),
measured by an exact replay on the step 18 run: dev `required` recall 92.6%, precision 74.2%, required on harmless 3.5%; 17.3 met
without a new model field (no prompt change, $0); 17.4 gate tests for advise / require_signoff on GitHub and GitLab. **17.6
`holdout5` once, default pair, 3 passes, first hidden set without case names: 98.1 / 9.5 / 0.705 / 95.2 / 97.8, guard 100%;
pentest required recall 90.5%, required on harmless 0.0%**; rules only 14.3 / 4.8 / 0.358 / 58.9 / 55.0. No sealed set is left.

**Model QA review, exploratory (13 Dec, `Plan step: none`, off by default):** `agent.qa_model` asks the model where a human tester should start; adds only, quotes must be changed lines, the level rises only to what both models agree, at most `consider`. `qa_dev`, default pair, 3 passes: macro F1 0.661 -> 0.71, file hit@3 53.6 -> 75-79%, required precision 80% and required on none 0% kept, any level on none 18.8 -> 22-25%; $0.14. Using it in 19.6 or by default needs a plan change. Details in the plan's progress log.

**Release v0.3.0 (13 Dec, `Plan step: none (packaging)`, PRs #117, #118):** `main` 2b450c6,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:01b342e390027a1deff43964b54aa700ed51e40944ce4a252d203b734ff84775`, signed; pinned in the examples, docs and demo README. Plan step 17
complete (pentest hotspots measured on `holdout5`); no interface change.

**Plan step 19, manual QA hotspots (13 Dec, management's request, agreed by the team):** does a change need a human QA tester,
where, and what to check (`manual_qa`: level, journeys, scenarios with expected results), rules only, advisory, reading no
security output. Built: 19.1 labelling guide (`benchmark/qa_cases/README.md`, waits for a management / QA sign-off), 19.3
`manual_qa.py` + `policy/manual_qa.toml`, 19.4 the "Manual QA" PR comment section; the five dev measures unchanged. 19.2 (about
100 blind-labelled ordinary PRs, 60 `qa_dev` / 40 sealed `qa_holdout`) goes to a separate labelling session plus Ahmed Ibrahim;
then 19.5 tuning on `qa_dev` and 19.6 the sealed set once. $0 of model money.

**Plan step 19.2, manual QA cases (13 Dec, labelling session, $0):** selection rule fixed first (`benchmark/qa_selection.json`), 95 cases from 24 public applications used nowhere else (`benchmark/qa_cases/`): `qa_dev` 60 (required 6, consider 22, none 32), `qa_holdout` 35 (required 6, consider 11, none 18), labelled blind; `validate_qa.py` 0 errors. Required is 12 of 95, short of the guide's goal of about a third (labels not changed to fit). Second labels on `qa_holdout` (13 Dec, a separate Claude session standing in for Ahmed Ibrahim, blind to the first labels and the QA rules): 0 validator errors, same level on 32 of 35, weighted kappa 0.891 (linear); the 3 disagreements are `none` vs `consider`. Waiting for a third person who did not build the rules (Ahmed Ibrahim or Abdelrahman) to settle them in `[labels.qa]` before any engine run.

**Plan step 19.5 (13 Dec, rules only, $0):** `benchmark/score_qa.py`; tuned on `qa_dev` (60 cases, 6 required): required recall
66.7%, precision 80.0%, required on none 0.0%, any level on none 18.8%, macro F1 0.661, file hit@3 53.6% (targets met: precision and
required on none). `qa_holdout` (35, second labels in PR #125, 3 disagreements to settle by a person who did not build the rules)
waits for 19.6.

**Plan step 14.4, job selection enforced (13 Dec, team decision on 14.3's report reported by Ahmed Tamer; for release
v0.3.1):** client catalogues get `settings.selection`, default `"enforce"`: `decide` runs the baseline and the jobs its rule
chooses (unchanged from 14.2 / 14.3), the others are skipped by their condition, the gate checks every chosen job. Any
problem runs every job; a job with no categories, triggers or profile always runs; `"advisory"` keeps every job running.
GitLab stays advisory (`--advisory` to decide and the gate) until a child pipeline exists. The PR comment lists skipped jobs.

**Release v0.3.1 (14 Dec, `Plan step: none (packaging)`, PRs #126, #127):** `main` 4dfc08e,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:e7093726091d25700d50d18ede379dd4c318ee0c7b6536248e5f8ee318b1420d`, signed; pinned in the examples, docs and demo README. Client job
selection enforced (14.4; GitLab advisory) and the Manual QA section in the PR comment (step 19).

**Plan step 19.6, `qa_holdout` scored once (14 Dec, rules only, $0):** 35 cases (6 required, 13 consider, 16 none): required recall 50.0% (3/6), precision 60.0% (3/5), required on none 6.2%, any level on none 12.5%, macro F1 0.555, file hit@3 42.1%; targets met only for the two false-alarm measures (`qa_dev`: 66.7 / 80.0 / 0.0 / 18.8 / 0.661 / 53.6). Most misses are `consider` changes the rules call none. No sealed QA set is left.

**Plan step 20.1, sealed `qa_holdout2` (14 Dec, separate labelling session, $0):** selection rule committed first
(`benchmark/qa_selection_holdout2.json`, 19.2's method); 42 cases from 11 public applications used nowhere else: required 7,
consider 18, none 17. Second labels by the same separate session at Ahmed Tamer's request: same level on 38 of 42, linear
weighted kappa 0.846; the 4 disagreements settled from the guide. Never open or tune on it; 20.5 scores it once.

**Plan step 20, the AI model in manual QA (14 Dec):** 20.1 sealed `qa_holdout2` (42 cases, separate session); 20.2 the model may name `required` only with an agreed, quoted R1-R6 hotspot; 20.3 its `required` was right 39% of the time on `qa_dev`, so it is capped at `consider` (dev macro F1 0.715, file hit@3 88%); 20.4 `agent.qa_model` on by default (team decision); **20.5 `qa_holdout2` once, 3 passes: macro F1 0.632 / 0.573 / 0.594 (rules only 0.515), file hit@3 92-96% (rules 56%), required recall 28.6% and required on none 11.8% (both from the rules), any level on none 29-41%.** The model finds where to test on unseen changes; deciding `required` remains weak. No sealed QA set is left.

**Release v0.3.2 (14 Dec, `Plan step: none (packaging)`, PRs #133, #134):** `main` ec72c58,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:d5d7d8ab047e55de5170535c083efb1e5ff41a3d828f24dfd840d4bbe35ffbf3`, signed; pinned in the examples, docs and demo README. The AI
model in manual QA on by default (plan step 20).

**Client simulation and plan step 21 (14 Dec):** a simulated client on the demo repo (disposable `sim/base`, v0.3.2, 8 PRs, expectations first, approach reviewed by Astra) passed job selection, dependency check, gate, comment and the catalogue trust boundary; found three gaps. Fixed: a PR changing the pipeline's own policy files requires review (PR #137, CI security); 21.1 `merge-check --present-state` catches a branch that still uses a name or lacks a control after the base moved (0 findings on the 66 real M3 pairs); 21.2 hotspots name the right function and point where facts fired (pentest file recall 90.5 -> 90.9% on replay; `qa_dev` unchanged); 21.3 the 8 PRs as `live_suite/client_sim/`, rules-only in CI. 21.4 (two-person approval on GitHub) needs a second account.

**Release v0.3.3 (14 Dec, `Plan step: none (packaging)`, PRs #137-#139):** `main` c47801b,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:d1f6e14a119350539d34f49fb15d7bb133a2bca274d7e9f1a0c502a9f3d96a88`, signed; pinned in the examples, docs and demo README. Fixes from
the client simulation: policy-file review, present-state merge check (21.1), hotspot grounding (21.2).

**Client demo on v0.3.3 (14 Dec, `Plan step: none (demo)`):** demo `main` 63f9f93 (pushed directly: the account is an admin and `enforce_admins` is still off), both workflows pinned to v0.3.3, catalogue and README from the generator (job selection on). The 8 simulation pull requests (#6-#13) closed, their waiting runs cancelled; branches `sim/*` kept; demo PR #5 (YAML import) stays open for the demo. Not yet re-run on v0.3.3.

**Day summary, 14 Dec 2026 (PRs #126-#140, about $1.5 of model cost):** step 19 finished (19.5 rules tuned, 19.6 `qa_holdout` once: only the false-alarm targets met); step 20 put the model in manual QA (on by default, capped at `consider`; on a fresh sealed `qa_holdout2` the right file is among the first three QA hotspots in 92-96% of the changes that need QA, `required` stays weak); 14.4 job selection enforced (team decision); a simulated client on the demo repo tested every feature on GitHub (approach and results reviewed by GPT-6.3 Astra, about $0.1) and step 21 fixed what it found; releases **v0.3.1** (job selection, QA section), **v0.3.2** (model QA on) and **v0.3.3** (simulation fixes).

**Plan step 14.1 reviewed (15 Dec, a Claude session at the request of GitHub `BRHM1`, $0):** the 27 tool profiles checked against their tools' documentation; 11 mappings added, none removed (Dockerfile and Kubernetes lint stand-ins for Checkov / Trivy config / KICS, `data_access` for the SQL rules of Bandit / gosec / Find Security Bugs, Snyk Container on dependency changes, dependency review on lock-file-only changes, KICS on Compose, Checkov on CI pipelines, TruffleHog history). 14.2 replay on the step 18 dev reference: client recall 97.6 -> 97.7% on 636 -> 651 coverable tests, unneeded jobs 0.14 -> 0.17 per case, guard 100%; targets met. Details in the plan's progress log.
**13.2 dev labels reviewed (15 Dec, a Claude session at the request of GitHub `BRHM1`, $0):** all 66 confirmed, no rescore; two
reversed practice cases also reverse non-code files (noted, kept). Details in the plan's progress log.
**`holdout3` labels reviewed (15 Dec, a Claude session at the request of GitHub `BRHM1`, $0):** all 76 confirmed, no rescore. One reversed
case (`intro-go-prest-...`) also reverses a `.mdc` note that names the SQL-injection advisory, a hint to the model; recorded, not
changed. Details in the plan's progress log.
**`holdout4` labels reviewed (15 Dec, a Claude session at the request of GitHub `BRHM1`, $0):** 61 of 62 confirmed; one fix case held only
the advisory's harmless follow-up commit and is now a decoy labelled `none`. Saved 13.4 runs rescored: default pair 90.8 / 4.5 / 0.678 /
94.6 / 92.5 -> 93.2 / 4.3 / 0.686 / 96.2 / 95.0 (the 13.4 numbers stay the milestone record). Details in the plan's progress log.

**Plan step 22.1-22.2, job selection by what a tool can find (22 Dec, rules only, $0; details in the plan's progress log):** 22.1 an oracle
over 6 public projects (5 more sealed for 22.5): 106 of 2828 commits make Bandit report something new (3.7%), 217 of 4215 for Semgrep (5.1%).
22.2 tool contracts (`tool_contracts.py`, not yet used by `decide`): Bandit would skip 47.6% of runs and miss 0 of 106, Semgrep 27.7% and 0 of
217 (Python-only commits 41.7%; the 30% target is missed because of JavaScript). Tuning data: 22.5 gives the honest number.

**Plan step 22.4, shadow mode (22 Dec, information only, $0):** `ci/shadow.py` says per chosen job whether its tool contract would skip it, in
`decision.json` and the PR comment, next to what the job really found (a would-skip job's new finding = a miss). What runs and the gate's
result are unchanged. Bandit only for now; shown on the client demo once an engine image with it is released.

**Plan step 22.3, AI over-rating (22 Dec, $0.41):** asking the models "does any outcome differ" was measured on dev and dropped (it
withdrew 8 real CVE fixes and 7 false alarms over 3 passes). Kept: `effect.py`, a proof in code that a Python change alters only the
form of a refusal, which withdraws the model's own claim (never the rules' floor). The `/apis/` edit: `medium` -> `low` 3/3; 5 planted
login holes stay `high` 15/15. Narrow: 24 of 2828 real commits; the dev false-alarm rate (6.9%) is unchanged.

**Plan step 22.5, tool contracts scored once on 5 sealed projects (22 Dec, $0):** Bandit missed 0 of 157 new findings and was not needed on 41.7% of 2363
commits; Semgrep 0 of 263 and 23.6% of 3864 (below the 30% target). Both pass the plan's decision rule. `decide` now
chooses a job only when the change could make its tool report something new (team decision 27 Dec, reported by Ahmed Tamer; on by default at Ahmed
Tamer's request, `settings.contracts = "show"` turns it off; Bandit only so far). First release: v0.3.4. The 22.3 method is accepted.

**Release v0.3.4 (27 Dec, `Plan step: none (packaging)`, PRs #153, #155):** `main` b56c88a,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:0132615e24f12bfdf1d0304048605757dfd4a5206e936dd771990cdbf5dc5abb`, signed; pinned in the examples, docs and demo README. Plan step
22: Bandit chosen by what the change could make it find (22.5), shown in the PR comment (22.4), and 22.3. A pipeline copied before it needs the
example's new step (docs/engine-image.md).

**Client demo on v0.3.4 (27 Dec, `Plan step: none (demo)`):** demo `main` 1ce5b40 (pushed directly; `enforce_admins` still off). Trial PRs #14-#17, one run
each: #17 (logout keeps the session alive) high, review required, **Bandit not chosen because it could not report anything new**; #16 (YAML import)
critical, Bandit chosen and fails; #14 (the `/apis/` edit) low, no Bandit, the app's own test fails; #15 (`SameSite=Strict`) medium, gate passes.
Nightly clean. Details in the plan's progress log. The simulation's s8 patch was redone for the new catalogue. Close #5 and #14-#17, never merge.

**Job choice on GitLab, run on a real GitLab (28 Dec, plan step 14.4, rules only, $0):** the chosen jobs run as a child pipeline
(`gitlab_client.py child`, `ci/gitlab/security-jobs-example.yml`). On a self-hosted GitLab CE 19.7: Bandit ran only for the YAML
import; the gate gave the expected result on 6 merge requests; a second person's approval works. Two bugs found there and
fixed: the dependency check never completed, and an approval stayed valid after a new commit. Needs v0.3.5.
Not tried: GitLab.com, the models on GitLab.

**Release v0.3.5 (28 Dec, `Plan step: none (packaging)`, PRs #158, #159):** `main` f5a0e42,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:88b8af4ffbcaf1155f18d2f63ceb38b4d42aa5928fc6e239017968d79d264a80`, signed; pinned in the examples, docs and demo README. Job choice
on GitLab. GitHub behaviour is unchanged, so the client demo stays on v0.3.4 (runbook, "Freeze").
**Plan step 23 agreed, 23.1 and the first half of 23.4 done (29 Dec, after an outside review; $0, no model run):** the plan
has a new step 23 (report by direction, a sealed set of real hole-opening commits, risk that never goes down on a re-run,
"needed tests" by what a tool finds, labels checked by people). Done: the scorer reports detection apart for changes that
**open a hole** (reversed fixes + planted) and changes that fix one, and human review on cases labelled `high` or more; the
old "test-selection recall" is now **"policy test recall"** (it follows from the labelled areas through our own catalogue).
Saved runs rescored: dev pair opens a hole **95.2%** of 273 runs (95% 92.0-97.2), fixes a hole 92.9% of 255; `holdout5` 21 of
21 and 82 of 84; review on dev cases labelled `high` or more 77.4% of runs, and **5 of 84 cases get review in some runs
only** (23.3). Not started: 23.2, 23.3, 23.5. Details: the plan's progress log.

**Plan step 25.1-25.3, manual QA like a senior tester (31 Dec, management's request, about $2):** the QA question now reads the
function around the change, where it is used and the PR's own words; the PR comment says what changed, who will notice, how to
test it step by step and what broken looks like; claims without a real line and plans with made-up names are dropped. `qa_dev`,
default pair, 3 passes: macro F1 0.691-0.693 (0.706-0.719 before), file hit@3 78.6-82.1% (85.7-89.3%), any level on `none`
31-34%: **better text, slightly lower scores**, to be won back in 25.5. Security measures unchanged. Not in a release yet. Next:
the team reads 10 comments (25.3), then 25.4 (new practice cases and a sealed set, a separate session).
*Same day, thinking switched on for the QA question (PR #168, agreed by the team):* both models think first, then the first one
checks both drafts against the code and writes the final answer, which replaces "both models must agree" for raising to
`consider`. 3 passes, means: macro F1 0.702, file hit@3 85.7%, any level on `none` 35.4%, about $0.0055 per change: better than
#167, still slightly below step 21.2 (0.715 / 88.1% / 34.4%); 25.5's bar is not met.

**Plan step 26 agreed, 26.9 first part (31 Dec, $0):** step 26 improves every feature, weakest first, for at most $8. The client PR
comment is rewritten for people: risk and what to do now first, plain words (`ci/plain_words.py`), details folded, failures always
shown; decisions and the gate are unchanged. In pipelines from the next release.

**Plan step 26.4, the merge check reads Django (31 Dec, rules only, $0; Abdelrahman to review):** 5 of 5 planted gaps found (0 before),
0 of 6 clean pairs and 0 of the 66 real pairs flagged; 159 long history windows of 6 Django projects: 0 findings; a login check
removed from 30 real views: noticed 30 times. Needs the next release.

**Plan step 26.5, the dependency check reads templates and loaded modules (31 Dec, rules only, $0; Abdelrahman to review):** a Flask app
with a vulnerable filter in a template was called `not_imported`; now `reachable` at the template's line. "Not affected" also when the
fix changed only modules the project never loads, or a template filter no template uses. M3 reach: the 15 old projects still 14 right,
the 5 new ones 4 (2 before); 0 reachable projects called safe. Needs the next release.

**Plan step 26.9, second part (31 Dec, $0):** the merge check, dependency check, decide, gate and nightly summaries use the same plain words
as the PR comment, verdict first; a failed vulnerability lookup is no longer shown as "no known vulnerability". Needs the next release.

**Plan step 23.2, sealed `holdout6` (31 Dec, $0):** 76 cases from 34 new projects: 40 real commits that opened a hole, 36 harmless.
Labelled by three separate Claude sessions (the second blind, from the diff alone: it saw 23 of the 40); a check by people is open
(23.5). Never open or tune on it; plan step 26.8 scores it once.

**Plan steps 25.5 / 25.8, manual QA scores first (1 Jan 2027, $4.3):** three small models score the change (0-100), fixed cut-offs give
the level, the text is written only when a test is needed; the model may now say `required`. 119 new practice cases with cut-offs fixed
before: macro F1 0.70-0.80 (`main` 0.60-0.61), any level on `none` 4-8% (27%), `required` right 74 of 79. Whole engine, 60 cases, 1 pass:
0.819 (`main` 0.61-0.63), file hit@3 92%. Used only with the default pair. Needs the next release.
**25.7, sealed `qa_holdout3` (50 cases) once, 3 passes: macro F1 0.783 / 0.802 / 0.780 (version before 0.537)**, `required` right 30 of 33, `required`
recall 62.5% (12.5%), any level on `none` 17.6% (29.4%), file hit@3 85-91%. Two targets missed: `required` recall and, by one case, any
level on `none`. Do not tune on it; no sealed QA set is left.

**Plan step 26, models (1 Jan 2027, about $8.0):** **new default: three voices**, `google/gemma-4-31b-it+qwen/qwen3.8-27b+qwen/qwen4-35b-a3b`, 93B
in all, only the third thinks. Dev 263, 3 passes: **97.2 / 6.9 / 0.805 / 97.1 / 96.8** (pair 94.1 / 6.9 / 0.800 / 95.7 / 95.0), same risk
93.9%, median 5.7 s, about $0.002 per change; a replay of saved verdicts, confirmed by one engine pass (96.6 / 8.1 / 0.812 / 97.0 / 96.4).
Thinking is on for writing mitigations (26.6): 15 of 15; upgrades are not measured with it, so it is off there. Off, bars missed: thinking for the pair (26.1), a score per area (26.2), scores that
lower a pentest (26.7); the pentest text waits for a person's comparison. Needs the next release; the client examples change with its pin.
**26.8, sealed `holdout6` once: real commits that opened a hole. Detection 56.7% (pair 50.0%, rules 17.5%), false alarms 14.8%**, category F1
0.470, test recall 66.7%, guard 100%. On the 23 openings a blind reader saw in the diff 78%, on the other 17 27%. **Say this number next to the
practice numbers.** Do not tune on it.

**Plan steps 27 and 28, pentest advice and a second warning (1 Jan 2027, about $1.4, team agreed):** one small model now asks of every code change who
could attack it and how (`pentest_model.score`, same time as the security question). Its score sets the pentest level with the rules; a likely
hole raises the risk to `medium` (never lowers). New practice set `dev_open` (53 real commits). **Sealed `holdout7` (56) once, before -> now:
pentest `required` recall 60.0 -> 66.7%, precision 71.4 -> 89.3%, on harmless 19.2 -> 3.9%; detection 71.1 -> 75.6%, false alarms 23.1% (same)**,
guard 100%. Dev pentest recall 94.3 -> 91.1%. Do not tune on `holdout7`; no sealed set of any kind is left. Needs the next release.

**Plan step 29, the attacker question asked three times (1 Jan 2027, $1.58, team agreed):** the mean of three answers counts (`agent.pentest_asks`).
New practice set `dev_open2` (48): detection 69.3 -> 74.7%, false alarms the same; dev unchanged. **Sealed `holdout8` (45) once, before -> now:
detection 54.2 -> 62.5%, false alarms 1.6% (same)**, guard 100%; pentest `required` recall 39.2 -> 37.2%, precision 87.0 -> 82.6%. Built but off: taking
back a "security fix" nobody can confirm (29.3: false alarms 13.5 -> 7.8% on practice, detection -1.9, limit 1). Do not tune on `holdout8`; no sealed set is
left. Needs the next release.

**Plan step 30, finding more pentests (1 Jan 2027, $0.75, team agreed):** an agreement rule (`agent.pentest_agree_at`) and a second reader (Gemma, Qwen3.8)
were tried; both off: the first gained 10 points on practice but 3 on the hidden set (bar 8), the second added more false flags. **Sealed `holdout9` (58)
once, engine as shipped: pentest `required` recall 73.0%, precision 74.2%, on harmless 7.1%; detection 77.8%, false alarms 10.7%**, guard 100%. Do not
tune on `holdout9`; no sealed set is left.

**Version 1.0.0 (2 Jan 2027, `Plan step: none (packaging)`):** the next release is **v1.0.0**, not v0.3.6 (never tagged). Same engine as after plan
step 30; only the version number changes. The team adds nothing more to the image before the presentation (Ahmed Tamer's decision). The
examples stay on v0.3.5 until the image is published, signed and pinned.

**Release v1.0.0 (2 Jan 2027, `Plan step: none (packaging)`):** `main` 09ac805,
`ghcr.io/ahmedtamermahmoud/change-intel@sha256:b47ba6e5cebd535ee22bd21ffa65785eefecaeeb246ba0c93bcb44c132823d5a`, signed (signature and SBOM in the registry; `cosign verify` not run
here); pinned in the GitHub, nightly and GitLab examples, the docs and the demo README, and the client examples now name the three models. A
pipeline copied before it needs the new pin and `model=` line together (docs/engine-image.md). The client demo moved to it the same day (below).

**Repository tidied (2 Jan 2027, `Plan step: none (docs)`):** new front-page README, a docs index (`docs/README.md`), an up-to-date engine guide;
five older documents moved to `docs/archive/` with every link updated. Nothing deleted, no code changed.

**Client demo on v1.0.0 (2 Jan 2027, `Plan step: none (demo)`, about $0.1):** demo `main` 8d53440 (both workflows re-pinned, three models; pushed directly). The 5 open PRs
re-run, one run each: as on v0.3.4, except **#17 (logout keeps the session alive): medium, no review, gate passes** (high on v0.3.4). Six repeats each: high in 3 of 6 on
v1.0.0, 5 of 6 on v0.3.4 (too few to call a difference); every run asks for a pentest. Nothing tuned on it. Nightly clean. Runbook updated.

## 7. Milestones

| Date (assumed) | Milestone | Status |
|---|---|---|
| 5 Nov | Execution plan | Done |
| 19 Nov | M1: change analysis, benchmark v1, first score | Done, exceeded |
| 3 Dec | M2: model assessment with evidence, risk-to-tests policy, CI on a demo repo, holdout fixed | Built and run on the demo repo (19 Nov, rules only + one GLM pass); model holdout scored 16 / 18 Nov |
| 17 Dec | M3: model comparison, PR comment report, merge logic-bug check + dependency auto-fix (first versions) | Built and measured (accuracy plan steps 1-5 done 21 Nov); holdout scoring moved to 21 Nov by team agreement (once, 3 repeats) |
| 3-7 Jan 2027 (was 31 Dec) | Final submission and presentation (organizer's new dates; slot shared separately; weekly meeting 4 on 31 Dec): live demo on unseen PRs, final benchmark report, setup guide | Report and setup guide done 22 Nov (brought forward at Ahmed Tamer's request), report corrected 12 Dec (numbers without case names, all four hidden sets): `docs/final-report.md`, `docs/setup-guide.md`; live demo not yet run |

## 8. Next steps (2 Jan 2027)

**Where we stand:** accuracy plan steps 1-14, 16-20 and 21.1-21.3 and 22 are done, as is the engine work of 25-30 (section 6; label checks and text reading by people are open); release **v1.0.0** is pinned in the examples
and docs; the client demo runs it too (section 6). Security dev reference (step 26.3, three voices, 3 passes): detection 97.2%, false alarms
6.9%, category F1 0.805, risk within one 97.1%, test recall 96.8%, guard 100%. Manual QA (rules + models): on the sealed `qa_holdout3`
macro F1 0.78-0.80, file hit@3 85-91%, `required` recall 62.5% (1 Jan, plan step 25.7). Security on `holdout6` (real hole-opening
commits, 1 Jan): detection 56.7%; on `holdout7` with steps 27-28: 75.6%, false alarms 23.1%; on `holdout8` with step 29: 62.5%, false alarms 1.6%; on `holdout9`: 77.8% and 10.7%. No sealed set is left.
OpenRouter key: limit $70, about $47.7 used (14 Dec); more spending needs the team's OK. `main` has no required checks: never
use `gh pr merge --auto`; merge only after reading every check green.

1. **Live demo on unseen pull requests (final presentation, 3-7 Jan 2027), the last open milestone.** The client demo
   (`abdelrahman-eladwy/change-intel-client-demo`) is on v1.0.0. Before the demo: add a **second GitHub account** as a reviewer
   of the `security-review` environment, then turn on `enforce_admins` (plan step 21.4 tests exactly this: approval, a new
   commit after approval, the nightly); close #5 and the trial PRs #14-#17, never merge them.
   Running order, set-up checklist and expected results: [docs/live-demo-runbook.md](docs/live-demo-runbook.md) (15 Dec; the old
   24 Nov guides `docs/archive/management-demo.md` and `change-intel/demo/REHEARSAL.md` show the earlier set-up). The 14 Dec simulation's 8
   pull requests are a replayable suite (`live_suite/client_sim/`) and a good script for the demo.
2. **Team decisions waiting:** step 15 (PR #78) and the roadmap (PR #74); whether to top up the OpenRouter key; whether the
   manual QA model's extra `consider` alerts on harmless changes (3 of 17 on `qa_holdout3`) are acceptable.
3. **Known limits to say out loud:** manual QA finds 10 of 16 `required` changes on unseen data (the other 6 are `consider`); the merge check's present-state rules cover Python (names, write-route controls) and JS / TS imports only; the GitLab
   adapter ran on a self-hosted GitLab only, never on GitLab.com; the dependency check needs the network (or the offline pack).
4. **Team reviews** of work one session did for its owner: Abdelrahman (2.2, 3.1-3.4, 4.1, 5.1, the image changes of 12-13
   Dec, 14.4 enforcement, step 21), Ahmed Ibrahim (5.2, the holdout `not_needed_tests` labels, the 13.2 and holdout3 / holdout4
   labels, the 14.1 tool profiles, 17.1 / 17.5 labels, the QA labels of `qa_dev`, `qa_holdout`, `qa_holdout2`).
5. **Smaller items:** the image's accepted `mcp` finding ends 31 Jan 2027 (`change-intel/.trivyignore.yaml`); delete the unsigned
   image `sha-d665a677f9e5`; close the superseded draft PR #101 and the stale handover PR #102; delete the demo's `sim/*`
   branches when nobody needs them.

## 9. How we work

- Branch + pull request for every change; CI must pass on Linux and Windows before merging.
- Follow [docs/accuracy-plan.md](docs/accuracy-plan.md): name the plan step in every PR (`Plan step: ...`),
  keep its order and method, and add each result to its progress log.
- Keep the hard rule: guard tests must keep passing (`uv run pytest`).
- Rerun `benchmark/score.py --model none --split dev` after any rule change and note the numbers in the PR.
- Update section 6 of this file when results change.
- Diff text, file contents and PR text are untrusted data for the model: never let them become
  instructions, never send secrets to a model.
