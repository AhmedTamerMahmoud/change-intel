# Live suite: real, fresh code and odd inputs, through the engine and the CI scripts

The benchmark measures accuracy on labelled cases we have looked at many times. The feature pack checks every
feature on our own demo app. The live suite asks a third question: **does the whole thing hold up on code it has
never seen, and on inputs nobody planned for?** It is not the benchmark (no dev/holdout split, `score.py` does not
read it); do not tune prompts or rules on what it shows.

## Run it

From `change-intel/`:

```bash
uv run python live_suite/run.py --model none                                         # free, all parts (~15 min)
uv run python live_suite/run.py --model openrouter:z-ai/glm-4.7 --part real --repeat 3  # the model on real code
```

Options: `--part real|edge|faults|deps|all`, `--only "py-*,E0*"` (globs on ids), `--keep` (keep the work
folder), `--offline` (skip the parts that need the network). Results: `live_suite/results/<time>_<model>.json`
and `.md`. Exit code 1 if any MUST check failed. A model run stops by itself after three HTTP 402 (no credit).

**Cost (GLM-4.7, direct mode, about $0.004 per case on these diffs):** `--part real` is 76 assessments, about
$0.33 per pass; `--repeat 3` cost $0.98 and took 70 min on 19 Nov. The other parts never call a paid model.

## Parts

| Part | What | Count |
|---|---|---|
| `real` | Real security fixes from public projects, from GitHub advisories published 6-19 Nov 2026 (after the model's cutoff; none in `benchmark/cases`). Each runs as the **fix** and, when the diff is small enough to read, reversed as a **revert** (the hole put back: what a careless refactor or a malicious PR looks like). Plus **benign** docs / test / refactor commits from the same projects. Python, JavaScript / TypeScript, Go. Diffs come from GitHub and are cached in `live_suite/.cache/` (git-ignored). | 37 fixes, 27 reverts, 12 benign (76) |
| `edge` | Odd changes through the real CLI (`python -m change_intel assess`) **and** `ci/run_assess.py`: binary, symlink, submodule, pure rename, deleted module, chmod, CRLF, non-ASCII / CJK / dash-leading / 230-character names, Latin-1 bytes, 1500 files, a 1 MB minified line, a merge commit, a bad ref, not a repo, garbage `--diff`, a CRLF patch file, no newline at EOF, hostile PR text, `--fail-on`, a bad config, an engine that hangs (fail-closed fallback). Rules only. | 34 |
| `faults` | A broken model, scripted (no money): API error, a crash in the provider, timeout, prose instead of a verdict, wrong types, empty call, a model that rates a high-floor change `none`, unknown category / test ids, a 300 KB and a hostile explanation. | 10 |
| `deps` | `depfix` against the **live** OSV and PyPI / npm registries (read-only lookups, nothing installed): jinja2 2.10, lodash 4.17.15, requests in `pyproject.toml` (bounds kept), a package not in the manifest. | 4 |

Every assessment, in every part, then goes through the CI scripts exactly as the workflow runs them:
`matrix.py` (baseline always in) → `render_comment.py` (under GitHub's 65,536-character limit, untrusted text
inert) → `guard_check.py` → `gate.py` four times (all passed + approved = pass; review required without
approval = fail; one test errored = fail; one result missing = fail).

## Checks

- **MUST** (a failure is a bug): no crash or traceback; expected exit codes; the guard invariants; valid
  `assessment.json` and `summary.md`; file names readable; time limits; the model answered (no fallback) in a
  model run; the floor holds against a model that says `none`; unknown ids dropped; fallbacks set human review;
  the CI chain above; depfix changes only the manifest and keeps bounds.
- **SHOULD** (judgement, a quality number): fix / revert rated at least medium, the right area, the right
  `change_type`; benign at most low; edge cases where the rules alone are expected to be blind (a deleted auth
  module, a skipped security test).
- With `--model none` the real-commit judgement checks show as `info`: they are what the rules alone see.

## Labels

The `areas` and the expected direction (fix, revert, benign) are our reading of each advisory and commit, not
reviewed by the benchmark owner. A reviewed subset can be promoted into `benchmark/cases` later (as a new
holdout, scored once).

## M3 suite: merge check and dependency fix (`m3.py`)

```bash
uv run python live_suite/m3.py --model none                                   # free
uv run python live_suite/m3.py --model openrouter:z-ai/glm-4.7 --repeat 3     # with the model
```

Options: `--part pairs|real|deps|reach|mitigate|all`, `--only "MP0*,DF01*"`, `--pairs-per-repo N`, `--keep`. Results:
`live_suite/results/<time>_m3_<model>.{json,md}`. Scenarios are in `m3_cases.py`, the depfix stage commands in
`m3_stage.py`.

| Part | What | Count |
|---|---|---|
| `pairs` | Planted branch pairs on a small Flask + FastAPI + JS / TS app: control gaps (decorators rolled out on one branch, a new route on the other), removed / renamed symbols (Python and JS), changed signatures (function, keyword, constructor, method), duplicate definitions, a return shape change only the tests see, four "emergent" pairs where each branch is mild and the merge is not (needs the model), and 15 clean pairs; plan step 3.1 added a JS / TS part (Express, Hono, Fastify, NestJS, Next.js app and pages routers): 13 control-gap and signature pairs plus the Express one that was a known limit, and 10 clean pairs. | 58 |
| `real` | Consecutive commits of flask, click and hono, and (plan step 3.2) netbox (Django), Netflix dispatch (FastAPI), outline (Koa), linkwarden (Next.js), hoppscotch (NestJS) and express, replayed as two branches from one base. They were merged one after the other in real life, so any finding is a false alarm (listed for a manual look). Clones are cached in `.cache/repos/`. | 66 |
| `deps` | Real upgrades with real installs (uv, Python 3.9 / npm), the project's own tests and an OSV scan as stages: jinja2 2.11 (Markup moved), werkzeug 2.2 (url_quote removed), urllib3 1.26 (method_whitelist removed), PyYAML 5.3 (no code change), pyproject bounds, a test that pins the old major (must not be "fixed" by editing the test), tests already failing, a prompt injection in the test output, a transitive-only package, three npm packages, urllib3 on Python 3.9 whose only safe release needs 3.10 (must fail, say why, ask no model). A `verified` result is re-checked on the produced branch in a fresh checkout. | 13 |
| `reach` | Reachability against live OSV advisories: PyYAML 5.3.1 (FullLoader, default `load`, `safe_load` only, not imported, tests only), Jinja2 2.11.3 (sandbox, `\|xmlattr` in a template), lodash 4.17.15 (`template`, `chunk` only, `zipObjectDeep`), Werkzeug `safe_join`, requests `Session`, urllib3 `PoolManager`, minimist, Pillow `ImageMath.eval`. Truth: reachable or safe. Key number: reachable projects called safe (must stay 0). | 15 |
| `mitigate` | No upgrade, patch the call site: PyYAML FullLoader and default `load`, lodash `zipObjectDeep`, a safe project (nothing to do), a test that needs `!!python/tuple`. Each risky case has a **real public PoC** under `tests/` (so the guard protects it) that must work before the patch and fail after it; a produced branch is re-checked in a fresh checkout. | 5 |

With `--model`, every merge check assesses A, B and the merge result with the model (as `merge-check --model`),
and depfix may ask the model for a code patch. MUST checks: no crash, the report's own rules (verdict follows the
worst finding, human review and the full test suite when there is a finding, evidence on every finding), structural
bugs caught, no structural finding on a clean pair, depfix status, tests never edited, only the manifest and the
allowed source file changed, the independent re-check passes, the user's checkout untouched. SHOULD: emergent bugs
caught, no finding at all on clean and real pairs, the expected version, a model patch applied when one is needed.
