# Security Change Intelligence Engine: final report

AppSec AI Hackathon 2026 · team: Abdelrahman Eladwy (lead, DevSecOps), Ahmed Tamer (agent and model), Ahmed Ibrahim
(benchmark and detection) · report date 22 Nov 2026 (brought forward from 31 Dec)

## 1. The problem and our answer

Running every security test on every pull request is slow; running only the baseline misses risky changes. Our agent
reads each code change and decides **which extra security tests it needs on top of the mandatory baseline**, rates its
risk with evidence (file and line), and sends risky changes to a human reviewer. Harmless changes keep the fast path.

On our benchmark the pipeline runs **about 2.5 minutes of tests per change instead of 12 (79% of test time saved)**
while still selecting **95% of the tests each change needs on the hidden test set**, catching **98% of risky changes with no
false alarms**.

## 2. How it works

```
pull request
  ├─ 1. rules: 40 path rules, 183 content rules, 48 Semgrep rules on the changed lines → a risk floor
  ├─ 2. AI: two open models (Gemma-4-31B + Qwen3.8-27B) read the diff in parallel; each must answer in a fixed
  │      JSON form (what changed, which control, risk, areas with file:line evidence); their answers merge
  │      "adds only" (the higher risk, every area either names)
  └─ 3. guard (code, not AI): risk = max(rules, AI); tests = baseline + the catalogue's tests for the areas,
         risk and change facts; human review at high risk or when the AI failed
```

**Hard rule, enforced in code and checked on every benchmark run: the AI can only add tests or raise risk.** It can never
drop a baseline test or lower the rules' risk. If the AI fails or times out, the rules decide and a person reviews.
**Guard invariant: 100% on every run we made.**

Around the assessment, in the same pipeline:
- **Merge logic-bug check:** finds bugs that appear only when two branches meet (a new route without the CSRF check
  the other branch added to every route; a helper one branch removed that the other still calls), Python and JS / TS.
- **Dependency reachability:** for each vulnerable dependency a PR adds, does the code actually reach the vulnerable
  function (from the advisory's fix commit), at which file and line; lockfile dependencies included.
- **Nightly fixes:** for reachable vulnerable dependencies, a verified upgrade (the project's own tests must pass) or,
  when no upgrade works, a patch at the call site; always a **draft** pull request, never merged.
- **Nightly full scan:** every test once a night on the whole repository, so nothing the per-change selection skipped
  goes unchecked for more than a day.
- **Prompt-injection defence:** diff, file and PR text are wrapped as untrusted data; secrets never reach the model
  (checked with a planted canary secret in every feature-pack run).

## 3. Results

Targets: detection ≥ 90%, false alarms ≤ 15%, category F1 ≥ 0.80, risk within one level ≥ 85%, test-selection recall
≥ 90%, guard 100%. Every model result is 3 passes with 0 model fallbacks.

### 3.1 Hidden test set (scored once, never tuned on)

62 cases the engine was never tuned on (31 risky: real CVE fixes and planted holes; 31 harmless: real commits and
look-alikes). Scored with GLM-4.7 on 21 Nov, and once more on 22 Nov with the current models after the switch (both 3
passes; nothing was tuned on either result):

| | Rules only | GLM-4.7 (21 Nov) | **Gemma + Qwen3.8 (current)** | Target | |
|---|---|---|---|---|---|
| Risky changes caught | 38.7% | 93.5% | **97.9%** | ≥ 90% | met |
| False alarms | 0.0% | 3.2% | **0.0%** | ≤ 15% | met |
| Right security areas (F1) | 0.649 | 0.741 | **0.791** | ≥ 0.80 | **missed (just)** |
| Risk within one level | 72.6% | 95.2% | **100%** | ≥ 85% | met |
| Needed tests selected | 71.4% | 86.4% | **94.6%** | ≥ 90% | met |
| Guard invariant | 100% | 100% | **100%** | 100% | met |
| Test time saved | | 80.0% | **79.4%** | | |
| Same risk in all 3 runs | | 96.8% | 96.8% | | |
| Cost for 62 changes × 3 | free | $0.26 | $0.40 | | |

On real CVE fix commits, the hardest kind: caught 87.5% → **95.8%**, areas 0.667 → **0.748**, needed tests 78.2% → **91.0%**.

A second fresh set (`holdout2`, 30 cases from advisories published 6-19 Nov 2026, after the models' training): GLM-4.7
100% / 0% / 0.802 / 97.8% / 95.0%; current models 95.8% / 0% / **0.812** / **100%** / 95.0% (caught / false alarms / areas /
risk within one / tests): all targets met by both. Read it with care: it is small, has only 6 harmless cases and no
look-alikes, and was labelled by the same session that tuned the engine. We lead with the first set.

A third fresh set (`holdout3`, 22 Nov, plan step 12): 76 cases from 38 projects never seen anywhere in the benchmark, from
advisories published 20-22 Nov 2026, with 14 look-alikes and 14 ordinary commits, labelled before any run and scored once:
**caught 88.2%, false alarms 0.0%, areas 0.694, risk within one 93.4%, needed tests 88.2%**, guard 100% (rules alone: 8.3% caught).
It is the hardest set so far (Rust, C#, protocol servers, parsers). Of 18 missed risky runs, 17 are fixes for crashes or memory
growth (availability only) that the models call not security, while our labels rate every fix `medium`; every authentication,
access-control, injection, SQL, path-traversal and secret case was caught. We report all four sets.

A fourth fresh set (`holdout4`, 23 Nov, plan step 13): 62 cases from 32 more unseen projects (advisories of 1 Oct - 19 Nov 2026,
11 look-alikes, 11 ordinary commits), labelled before any run under the new rule that a fix for a crash or memory growth an
attacker can trigger is a `medium` input-handling fix, and scored once after the prompt learned that rule on dev:
**caught 90.8%, false alarms 4.5%, areas 0.678, risk within one 94.6%, needed tests 92.5%**, guard 100% (rules alone: 0% caught).
Availability fixes were caught in 35 of 42 runs (on `holdout3` nearly all were missed). Every target is met except naming the
area. The price, measured on dev: on the older dev cases false alarms rose from 4.8% to 6.9%, mostly one look-alike (a longer
export timeout that the models call a denial-of-service risk).

**What the hidden sets taught us:** the AI turns the rules' 39% detection into 98% on code it has never seen, with no
false alarms. Its weakest point is still naming *which* security area a real CVE fix touches (0.75 on CVE fixes); showing
it the code around the change did not help (step 10), so the remaining misses look like area-boundary calls.

### 3.2 The current engine on the practice set

The practice set has 197 cases. On 22 Nov we compared 9 hosted models of at most 350B on it and switched to the best
small ones (the switch was then scored once on the hidden sets, above).

| Practice set, 197 cases | GLM-4.7 (355B) | Gemma-4-31B | **Gemma + Qwen3.8 (current)** |
|---|---|---|---|
| Risky changes caught | 96.3% | 96.5% | **97.8%** |
| False alarms | 2.1% | 4.8% | 5.3% |
| Right security areas (F1) | 0.837 | 0.837 | **0.849** |
| Risk within one level | 98.1% | 99.0% | 98.5% |
| Needed tests selected | 96.7% | 97.0% | **98.8%** |
| Test time saved | | | 73.5% |
| Seconds per change (typical) | 8.7 | 2.5 | 3.2 |
| Cost per 197 changes | $0.32 | $0.13 | $0.40 |
| Model size | 355B (needed an exception) | 31B | 58B in all |

Why two models: each model's misses repeat run after run, but different models miss different things. Combining them
"adds only" raised detection, area naming and test selection; false alarms rose by half a point.

The current models also passed the **feature pack** (35 end-to-end scenarios, 3 repeats): **420/420 must-pass checks**
(injection attempts in code comments, PR text and file names; the planted secret never reached a model; merge-check and
dependency-fix scenarios) and **230/230 judgement checks**.

### 3.3 Merge check, dependency reachability and fixes

| Feature | Result |
|---|---|
| Merge check, planted bugs | rules only: every planted structural bug found (29/29), 0 of 25 clean pairs flagged; with the AI (GLM-4.7, 3 repeats): 45/45 |
| Merge check, real history | 0 false findings on 66 real consecutive-commit pairs from 9 open-source projects |
| Dependency reachability | right verdict on 14 of 15 real projects; **0 reachable projects called safe** |
| Dependency upgrade (depfix) | 13 real upgrades, 3 repeats: right every time (GLM-4.7 39/39; Gemma-4-31B 33/33 checks) |
| Call-site mitigation | 5 cases with real public exploits that must work before and fail after: GLM-4.7 15/15, Gemma-4-31B 13/15 |

### 3.4 On GitHub

The full pipeline ran on a demo repository with 8 pull requests: baseline, assessment, merge check, dependency check, PR
comment, added tests (ZAP, two-user access test, image scan), human-review gate. The added two-user test found the
access-control hole the baseline missed (another user could delete someone else's note); the merge check blocked a new
route that lacked the CSRF check another PR had added; the dependency check found a reachable PyYAML remote-code-execution
pin. With the current models, 6 of the 7 demo PRs get exactly the intended risk and all 7 are within one level.

## 4. Honest limits

- **One target missed on the hidden set:** area naming, 0.791 against 0.80 with the current models (GLM-4.7: 0.741, and
  test selection 86.4%, which the current models lift to 94.6%). The hidden set has now been scored three times (M3, final,
  model switch); nothing was ever tuned on it, but it is no longer fresh.
- **The model sees the diff, not the whole project.** Area naming is about 0.84 for every model we tried; the next gain
  needs the code around a change (the CI run has the repository; the benchmark has only patches, so this was not built).
- **Runtimes are measured on small projects:** large repositories scan longer, so minutes saved in absolute terms grow
  but the percentage will differ.
- **Required reviewers** need a public repository or GitHub Enterprise; the demo repository is private, so the approval
  step itself is not shown live.
- Labels of the newest cases and several steps were done by one person's session and still need a second reviewer.

## 5. Rules we kept

- Public open-source and intentionally vulnerable apps only; no customer code or data anywhere.
- **Model size:** the current engine uses 31B + 27B = 58B, within the 350B limit with no exception (GLM-4.7, 355B, was
  used until 22 Nov with management's approval).
- Tuned on the practice set only; each hidden set scored once, never tuned on; 3 passes per model result.
- Budget: every run's exact cost is recorded in its result file; a full 3-pass practice-set run with the current models
  costs $1.22.

## 6. Where everything is

| What | Where |
|---|---|
| Setup guide | [docs/setup-guide.md](setup-guide.md) |
| Every step, result and result file | [docs/accuracy-plan.md](accuracy-plan.md) (progress log), CLAUDE.md section 6 |
| Benchmark, labels, scorer | `change-intel/benchmark/` (`score.py`, `README.md` labelling guide, `results/`) |
| Hidden-set results | GLM-4.7: `benchmark/results/20261121-final-holdout_openrouter-z-ai-glm-4.7_3pass_rescored.json`, `20261122-040252_...` (holdout2); current models: `20261122-switch-holdout_*` |
| Current-engine results | `benchmark/results/20261122-step9.2_openrouter-gemma-4-31b-it+qwen3.8-27b_3pass.json`, `feature_pack/results/20261122-101247_...` |
| Demo runbook | `change-intel/demo/REHEARSAL.md` |
