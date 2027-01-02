# Security Change Intelligence Engine: final report

AppSec AI Hackathon 2026 · team: Abdelrahman Eladwy (lead, DevSecOps), Ahmed Tamer (agent and model), Ahmed Ibrahim
(benchmark and detection) · report date 22 Nov 2026 (brought forward from 31 Dec) · updated 6 Dec 2026 for the
client design · **updated 12 Dec 2026** after an outside review: current numbers measured without benchmark case names
(plan step 18), the hidden sets in one table, corrected claims · **updated 15 Dec 2026**: manual QA hotspots
(plan steps 19-20, section 3.6) · **updated 29 Dec 2026**: releases up to v0.3.5, job choice on
GitLab and on the demo's live pull requests

## 1. The problem and our answer

Running every security test on every pull request is slow; running only the baseline misses risky changes. Our agent
reads each code change and decides **which extra security tests it needs on top of the mandatory baseline**, rates its
risk with evidence (file and line), and sends risky changes to a human reviewer. Harmless changes keep the fast path.

**The AI only adds:** it can raise risk and add tests, never drop a mandatory scan or lower the rules' risk (enforced in
code, 100% on every run). On our latest 263-change practice set, measured as a real pull request is seen (no benchmark case
names, plan step 18), three small models together (93B in all, since 1 Jan 2027) catch **97.2% of risky changes** with **6.9% false alarms**, name the
right security areas at **F1 0.805**, and select **96.8% of the tests our policy maps to each change's security areas**;
the rules alone catch 43.8%.
**The hardest test is real mistakes.** On 40 real commits that quietly opened a hole (`holdout6`, 1 Jan 2027, section 3.1) the engine
catches **56.7%**, and **78%** of those a careful reader can see in the change; the rules alone catch 17.5%. This is what to expect from
it on an honest mistake, and why it works next to scanners and reviewers, never instead of them.
Across the five earlier hidden sets, mostly security fixes, scored once each, detection was **88.2-98.1%** and test selection **88.2-97.8%** (section 3.1); the
newest, `holdout5` (13 Dec), is the first scored without case names: **98.1% / 9.5% / 0.705 / 95.2% / 97.8%**. Naming the security area is the weakest point. The selected tests take about **3.2 of 12.2
runner-minutes per change (74% fewer)**, a model built from measured per-test runtimes on small projects.

After the management demo of 24 Nov, management approved the agent and how it decides, but not how it plugged into a
pipeline (a 672-line workflow copied into each repository, our own scanners, GitHub only). Since 2 Dec the product is a
**decision maker for the client's own security jobs**: one small signed image decides which of the client's existing
scans run on a pull request and judges their results; the client keeps its tools and sets its own minimum baseline.
Replayed on our practice set it chose **99.2% of the needed tests that the sample client's jobs can stand in for** (our own
catalogue: 98.0%); one needed test, the two-user access test, has no client job to map to. On 150 real pull requests it would
have skipped **384 of 450 optional job runs**. The team switched selection on (plan step 14.4, 13 Dec; release v0.3.1), so
from v0.3.1 these savings are real for GitHub clients; on GitLab the choice works from v0.3.5 (section 3.5).

At management's request the agent also says whether a change needs a **human QA tester**, where to start and how to test
it, step by step (steps 19-25). On 50 unseen changes (`qa_holdout3`, 1 Jan 2027) it agreed with the labels at macro F1
**0.78-0.80** (0.54 before this work), named the right file among its first three in 85-91% of those that need QA, and when it said
*required* it was right 30 of 33 times. It finds 10 of the 16 changes that truly require a tester; the other 6 still get
`consider`. This part is advice.

## 2. How it works

```
pull request
  ├─ 1. rules: 40 path rules, 183 content rules, 54 Semgrep (AST) rules on the changed lines → a risk floor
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
- **Manual penetration-test hotspots (plan step 17):** for each pull request, whether a human pentest is needed (`none`,
  `consider`, `required`), why, and where (file, line, function, what to try), shown in the PR comment; advice only unless
  a client sets `pentest = "require_signoff"`, which makes a `required` one need the review. Since 1 Jan 2027 a model
  also looks at every change as an attacker would. On `holdout7`, when it says `required` it is right 89% of the time and it
  flags 4% of the harmless changes; it finds 67% of the changes that need one. On `holdout8`: 83%, 0% and 37%; on `holdout9`: 74%, 7% and 73%.
- **Manual QA hotspots (plan steps 19-20):** for each pull request, whether a human QA tester should look at it (`none`,
  `consider`, `required`), the user journeys it touches and scenarios with expected results, in a "Manual QA" section of
  the PR comment. Rules first; since 1 Jan 2027 three small models score the change and may raise the level, also to `required`, with test steps a person can follow. Advice
  only: no risk, test or gate changes.
- **Prompt-injection defence:** diff, file and PR text are wrapped as untrusted data; private files (`.git/config`, `.env`)
  are withheld from the model, and a planted canary secret never reached a model in any feature-pack run.

### 2.1 In a client's own pipeline (since 2 Dec)

```
pull request
  ├─ decide        (our image)  the assessment above + the client's catalogue → which client jobs run, review or not
  ├─ client jobs   (their tools, licences, runners) + change-intel's merge check and dependency check (our image)
  ├─ human-review  (GitHub)     only when required; the PR's author cannot approve it
  └─ gate          (our image)  the one required check
```

- **Client catalogue** (`.change-intel/catalogue.toml`, read from the base branch, never from the PR): each job's result
  file and format (SARIF, JUnit or exit code), the areas, risk and triggers it covers, and the client's own baseline. The
  same hard rule holds: the AI picks only jobs that exist, never removes a baseline job.
- **Tool knowledge base:** 27 profiles of well-known tools (8 SAST, 5 SCA, 2 secrets, 4 IaC, 4 container, 3 DAST, 1 CI), so
  onboarding fills most of a catalogue from defaults.
- **`change-intel init`:** reads the client's workflows, drafts the catalogue and wires the jobs in; tried on the real
  workflows of pypi/warehouse, google/osv-scanner and anchore/syft: all 11 patched workflows valid.
- **Gate:** fails closed when a chosen job was skipped or left no result, when a baseline job did not pass, or when a
  required approval is missing. It counts only the findings a PR introduced (`findings = "new"`), and trusts a result
  file only when it matches the SHA-256 its own job output, so a job that runs the PR's code cannot swap another job's
  report (found and fixed in our own review, 3 Dec).
- **Air-gapped clients:** the dependency check reads the client's mirrors and a signed offline advisory pack that we
  publish every week (PyPI + npm); without data the answer is `unknown` and a review, never "safe".
- **Packaging:** image about 814 MB (it bundles Semgrep for our own deterministic rules; the client keeps its own scanning
  jobs), non-root, signed with cosign, with an SBOM; releases v0.1.0 to **v1.0.0** pinned by digest. **Job selection** is on from v0.3.1
  (plan step 14.4); `selection = "advisory"` keeps every client job running.

## 3. Results

Targets: detection ≥ 90%, false alarms ≤ 15%, category F1 ≥ 0.80, risk within one level ≥ 85%, test-selection recall
≥ 90%, guard 100%. Every model result is 3 passes with 0 model fallbacks.

### 3.1 Hidden sets (each scored once per milestone, never tuned on)

Five sets the engine was never tuned on, each labelled before any run. They were scored on different engine versions, so
they are not one clean measurement of today's engine.

| Set | Cases (harmless) | Engine | Caught | False alarms | Areas F1 | Risk ±1 | Needed tests | Guard |
|---|---|---|---|---|---|---|---|---|
| Original holdout | 62 (31) | step 9, Gemma + Qwen3.8 | 97.9% | 0.0% | 0.791 | 100% | 94.6% | 100% |
| `holdout2` | 30 (6) | step 9, Gemma + Qwen3.8 | 95.8% | 0.0% | 0.812 | 100% | 95.0% | 100% |
| `holdout3` | 76 (28) | step 12, Gemma + Qwen3.8 | 88.2% | 0.0% | 0.694 | 93.4% | 88.2% | 100% |
| `holdout4` | 62 (22) | step 13, Gemma + Qwen3.8 | 90.8% | 4.5% | 0.678 | 94.6% | 92.5% | 100% |
| **`holdout5`** | 56 (21) | step 17, Gemma + Qwen3.8, **no case names** | **98.1%** | **9.5%** | **0.705** | **95.2%** | **97.8%** | 100% |
| *Rules only, original holdout* | | | 38.7% | 0.0% | 0.649 | 72.6% | 71.4% | 100% |

All model rows: 3 passes, 0 fallbacks. Targets met on every set: false alarms, risk within one level, guard. Detection and
test selection were met on four of five (`holdout3` missed both: 17 of its 18 missed risky runs were availability-only
fixes, which step 13 then addressed). Area naming met the target only on `holdout2`.

Read with care:
- **Case names (found 12 Dec, plan step 18):** every hidden-set run above except `holdout5` showed the model the benchmark case name
  (`decoy-...`, `fix-...-xss`). Removing it lowered practice-set detection by 3.3 points (section 3.2), so these numbers are
  likely a little high. No hidden set was left to re-score.
- The original holdout was scored three times at agreed milestones (M3, final, model switch; GLM-4.7 on 21 Nov: 93.5% /
  3.2% / 0.741 / 95.2% / 86.4%); nothing was tuned on it, but it is no longer fresh.
- **`holdout4` label review (15 Dec):** one of its 32 fix cases held only a harmless follow-up commit (the advisory's real
  fix is another commit), so it is now a look-alike labelled `none`; the AI had rated it `none` in all 3 runs. The saved
  runs rescored on the corrected labels (no new run): 93.2% / 4.3% / 0.686 / 96.2% / 95.0%. The table keeps the
  milestone numbers. The other 61 labels were confirmed.
- `holdout2` is small (6 harmless cases), has no look-alikes and came from commits the live suite had already used.
- `holdout3` and `holdout4` come from projects used nowhere else in the benchmark, with advisories published after the
  models' release (1 Oct - 22 Nov 2026).

**Real commits that opened a hole (`holdout6`, 1 Jan 2027, plan steps 23.2 and 26.8).** The sets above are mostly security fixes, some of them
reversed. This one has 40 commits in which a developer really introduced a vulnerability, and 36 harmless ones, from 34 projects used
nowhere else. Scored once, 3 passes, 0 fallbacks:

| | Rules only | Two models (before) | **Three models (now)** |
|---|---|---|---|
| Openings caught (medium or more) | 17.5% | 50.0% | **56.7%** (47.7-65.2%) |
| - of the 23 a blind reader saw in the change | | 72% | **78%** |
| - of the 17 the blind reader did not see | | 20% | **27%** |
| False alarms | 0.0% | 12.0% | **14.8%** |
| Right security areas (F1) | 0.281 | 0.455 | **0.470** |
| Risk within one level | 67.1% | 80.3% | **82.0%** |
| Policy tests selected | 37.3% | 62.7% | **66.7%** |
| Guard | 100% | 100% | **100%** |

Real mistakes look harmless in the change: the blind reader found 23 of the 40. The engine is about as good as that one careful
reading, and it reads every change in seconds. The labels come from Claude sessions; a check by people is open. File:
`benchmark/results/20270101-step26.8_holdout6.json`.

**A second look from the attacker's side (`holdout7`, 1 Jan 2027, plan steps 27 and 28).** One model now also asks of every code change:
who could attack this, how, and through which line? 30 new hole-opening commits and 26 harmless ones, 26 new projects, scored once,
3 passes; "before" is the engine without that question on the same answers:

| | Before | **Now** |
|---|---|---|
| Openings caught (medium or more) | 71.1% | **75.6%** (65.8-83.3%) |
| False alarms | 23.1% | **23.1%** (6 of 26 cases) |
| Changes that need a pentest, flagged `required` | 60.0% | **66.7%** |
| - flagged `required` or `consider` | 61% | **75%** |
| `required` that was right | 71.4% | **89.3%** |
| Harmless changes flagged `required` | 19.2% | **3.9%** |

The advice is now much more often right; false alarms on real harmless commits are still above our 15% target. `holdout6` and `holdout7`
are different samples, so 56.7% and 75.6% must not be read as progress from one to the other. File:
`benchmark/results/20270101-step27-28_holdout7.json`.

**Asking three times (`holdout8`, 1 Jan 2027, plan step 29).** The attacker question is now asked three times at once and the average counts.
24 new hole-opening commits and 21 harmless ones from 22 new projects, scored once, 3 passes, against the version before on the same answers:

| | Before | **Now** |
|---|---|---|
| Openings caught (medium or more) | 54.2% | **62.5%** (50.9-72.8%) |
| - those a careful blind reader also saw | 56% | **69%** |
| False alarms | 1.6% | **1.6%** (1 of 63 runs) |
| Risk within one level | 87.4% | **89.6%** |
| `required` pentest that was right | 87.0% | 82.6% |
| Changes that need a pentest, flagged `required` | 39.2% | 37.2% |

False alarms are well inside our 15% target. On this set the pentest advice is right when it speaks but misses most changes that need one. Each
hidden set is a different sample, so compare only within a table. Files: `benchmark/results/20270101-step29.4_holdout8.json`,
`20270101-step29_before-and-replays.json`.

**The same engine on a fourth set of real hole-opening commits (`holdout9`, 1 Jan 2027, plan step 30).** 30 openings and 28 harmless commits from 29
new projects, scored once, 3 passes:

| | `holdout9` |
|---|---|
| Openings caught (medium or more) | **77.8%** (68.2-85.1%) |
| False alarms | **10.7%** (target 15%) |
| Changes that need a pentest, flagged `required` | **73.0%** |
| `required` that was right | 74.2% |
| Files a tester should look at, named | 90.4% |

Two ideas to find more pentests were tested here and on practice cases and did not earn their place (an agreement rule: +3 points, the plan asked
for 8; a second model: more false flags), so both are off. Files: `benchmark/results/20270101-step30.3_holdout9.json`,
`20270101-step30_pentest-variants.json`.

**What the earlier hidden sets taught us:** the AI turns the rules' 39% detection into 88-98% on code it has never seen, with few
false alarms. Its weakest point is naming *which* security area a real CVE fix touches; more model questions and showing
the code around a change did not help (steps 10, 11), so the remaining misses look like area-boundary calls.

### 3.2 The current engine on the practice set

**Since 1 Jan 2027 (plan step 26.3) a third small model that thinks first, Qwen4-35B, joins the pair.** 3 passes, no case names:

| Practice set, 263 cases | Two models (12 Dec) | **Three models (now)** |
|---|---|---|
| Risky changes caught | 94.1% | **97.2%** |
| False alarms | 6.9% | **6.9%** |
| Right security areas (F1) | 0.800 | **0.805** |
| Risk within one level | 95.7% | **97.1%** |
| Policy tests selected | 95.0% | **96.8%** |
| Same risk in all 3 runs | 94.3% | 93.9% |
| Human review on changes labelled high or more | 77.4% | **80.2%** |
| Time per change (median) | 5.2 s | 5.7 s |

The three-model column merges saved answers pass by pass through the same rules; one full run confirmed it (96.6% / 8.1% / 0.812 / 97.0% /
96.4%, where the two models alone had 93.2% / 6.9%). The rest of this section describes the two-model engine of 12 Dec.

The practice set has 263 cases (the newest 66 added 23 Nov). Current reference, 12 Dec, default pair, 3 passes, 0 fallbacks:

| Practice set, 263 cases | Rules only | Case name shown (step 16) | **Case name hidden (step 18, current)** |
|---|---|---|---|
| Risky changes caught | 43.8% | 97.4% | **94.1%** |
| False alarms | 0.0% | 6.9% | **6.9%** |
| Right security areas (F1) | 0.616 | 0.805 | **0.800** |
| Risk within one level | 69.6% | 97.3% | **95.7%** |
| Policy tests selected | 64.0% | 97.3% | **95.0%** |
| Same risk in all 3 runs | | 92.8% | **94.3%** |
| Cost per 263 changes × 3 | free | $1.35 | $1.41 |

The benchmark used to start each model request with the case name, which our labels chose after knowing the answer; a real
pull request has only a number. Hiding it lowered real-CVE detection from 96.5% to 92.3% (8 risky cases raised less often,
none more often); the current column is what a client gets. A one-pass check with the PR titles also hidden gave the same
numbers (94.3% / 6.9% / 0.804 / 95.8% / 95.3%): the models read the code, not the author's words.

**The same run, by what the change does (plan step 23.1, 29 Dec; saved runs rescored, no new run):**

| Practice set, default pair, 3 passes | Runs | Rated medium or more | 95% interval | Rules only |
|---|---|---|---|---|
| **Opens a hole** (50 reversed fixes + 41 planted changes) | 273 | **95.2%** | 92.0-97.2% | 68.1% |
| Fixes a hole (85 real advisory fixes) | 255 | 92.9% | 89.1-95.5% | 17.6% |

On `holdout5`: opens a hole 21 of 21 runs (7 reversed fixes; interval 84.5-100%), fixes a hole 82 of 84. Read with care: a
reversed fix is made by us from a real fix and a planted change is written by us; neither is a developer's real mistake
(plan step 23.2 collects those). **Human review** on the 84 practice cases labelled `high` or more: required in 77.4% of
runs; in every run for 63 cases, in none for 16, and **in some runs only for 5**, where a re-run can remove the review
(plan step 23.3 closes that).

"Policy tests selected" was called "needed tests selected" before 29 Dec. The label lists the tests our own catalogue maps
to the labelled security areas, so it measures area naming seen through the policy; no tool was run to show the test finds
the problem. Where a tool run does stand behind the choice (Bandit and Semgrep, plan step 22, section 3.5), we say so.

Model choice (22 Nov, 197 practice cases, case names shown): GLM-4.7 (355B) 96.3% / 2.1% / 0.837 / 98.1% / 96.7%, 8.7 s per
change; Gemma-4-31B 96.5% / 4.8% / 0.837 / 99.0% / 97.0%, 2.5 s; Gemma + Qwen3.8 (58B) 97.8% / 5.3% / 0.849 / 98.5% / 98.8%,
3.2 s. Why two models: each model's misses repeat run after run, but different models miss different things. Combining them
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
| Call-site mitigation | 5 cases with real public exploits that must work before and fail after: GLM-4.7 15/15; Gemma-4-31B 13/15, **15/15 since it thinks first (1 Jan 2027)** |

### 3.4 On GitHub

The full pipeline ran on a demo repository with 8 pull requests: baseline, assessment, merge check, dependency check, PR
comment, added tests (ZAP, two-user access test, image scan), human-review gate. The added two-user test found the
access-control hole the baseline missed (another user could delete someone else's note); the merge check blocked a new
route that lacked the CSRF check another PR had added; the dependency check found a reachable PyYAML remote-code-execution
pin. With the current models, 6 of the 7 demo PRs get exactly the intended risk and all 7 are within one level.

**Client design, public demo `abdelrahman-eladwy/change-intel-client-demo` (2-5 Dec):** the same Notes app with the client's
own jobs (its tests, Gitleaks, Bandit, OSV-Scanner) and change-intel's `decide`, merge check, dependency check,
`human-review` and `gate`, about $0.01 of model cost per round of PRs:

| Pull request | Result |
|---|---|
| Friendlier page text | risk none, gate passes |
| New search route (with login and owner checks) | risk low, gate passes |
| Removes the login and owner check on delete | risk high with file:line evidence, the app's own tests fail, review required |
| Imports notes with `yaml.load(FullLoader)` on PyYAML 5.3.1 | risk critical; dependency check: PyYAML reachable at `app.py:191`, review required; Bandit "1 new of 1", OSV-Scanner "2 new of 2": gate fails |

Lesson from the demo: its owner twice merged a blocked PR with an administrator override (both reverted the same day).
The gate holds only when branch protection binds administrators too; the setup guide now says so.

### 3.5 Choosing among a client's own jobs (plan step 14)

Rules fixed before any run; no model was tuned on these results.

| Test | Result |
|---|---|
| **Practice set replay** (14.2): the saved runs of 263 practice cases, against a sample client catalogue (Gitleaks + Semgrep baseline, Fortify, Snyk, Trivy image, ZAP, Checkov, zizmor) | the client's jobs covered **99.2%** of the needed tests they can stand in for (our own catalogue: 98.0%); **0.13 unneeded jobs per change** (ours: 0.72 tests); guard 100%; rules only 80.7% |
| **Real history** (14.3): the last 50 merged PRs each of pypi/warehouse, google/osv-scanner and anchore/syft, with catalogues of CodeQL, zizmor and OSV-Scanner | the models would skip **384 of 450** optional job runs (rules only: 400). **1 skipped job found something**: a workflow finding that was already on the base branch, not caused by the PR |

The real-history result is a weak signal: CodeQL and OSV-Scanner found nothing new on any of the 150 PRs, so it shows
how much would be skipped, not yet that nothing important would be. Switching selection on (14.4) is a team decision.

### 3.6 Manual QA hotspots (plan steps 19-20)

Ordinary feature and bug-fix pull requests from 35 public applications used nowhere else, labelled blind by a separate
session with a guide the team signed off (19.1), second labels on both hidden sets. Practice set `qa_dev` (60 cases, 6
`required`); hidden sets `qa_holdout` (35, 6 `required`, rules only) and `qa_holdout2` (42, 7 `required`), each scored once.

| | Target | `qa_dev`, rules only | `qa_dev`, rules + model (3 passes) | `qa_holdout`, rules only | `qa_holdout2`, rules only | **`qa_holdout2`, rules + model (3 passes)** |
|---|---|---|---|---|---|---|
| Right file among the first three hotspots | ≥ 85% | 53.6% | 85.7-89.3% | 42.1% | 56.0% (14/25) | **92.0-96.0%** |
| Three-level macro F1 | ≥ 0.70 | 0.661 | 0.706-0.719 | 0.555 | 0.515 | **0.573-0.632** |
| `required` found | ≥ 85% | 66.7% | 66.7% | 50.0% (3/6) | 28.6% (2/7) | **28.6% (2/7)** |
| `required` right when named | ≥ 75% | 80.0% | 80.0% | 60.0% | 33.3% (2/6) | **33.3%** |
| `required` on changes that need no QA | ≤ 10% | 0.0% | 0.0% | 6.2% | 11.8% (2/17) | **11.8%** |
| Any level on changes that need no QA | ≤ 15% | 18.8% | 34.4% | 12.5% | 29.4% | **29.4-41.2%** |

What it shows: the model is good at **where** to test (the right file in the first three hotspots for 92-96% of unseen
changes that need QA, up from 56% with rules alone), but deciding **whether** a change needs a QA tester stays weak: the
rules find 2 of the 7 changes that truly require one, and the model may not add `required` (on the practice set its
`required` was right only 39% of the time, so it is capped at `consider`). And about a third of the changes that need
no QA still get at least `consider` (29-41% on `qa_holdout2`, of which 29% comes from the rules alone). Files: `benchmark/results/20261213-step19.5_*`, `20261214-step19.6_*`,
`20261214-step20.5_*` (hidden sets), `20261214-step21.2_*` (current practice-set reference).

**Update, 1 Jan 2027 (plan step 25).** The table above is the version of 15 Dec. Now three small models score each change from
0 to 100, fixed cut-offs give the level, and the explanation and test steps are written only when a test is needed. Scored once
on a fresh hidden set, `qa_holdout3` (50 changes from projects used nowhere else, 16 `required`), 3 passes:

| | Target | Version before (1 pass) | **Now (3 passes)** |
|---|---|---|---|
| Three-level macro F1 | ≥ 0.70 | 0.537 | **0.783 / 0.802 / 0.780** |
| Right file among the first three hotspots | ≥ 85% | 84.8% | **90.9 / 90.9 / 84.8%** |
| `required` found | ≥ 85% | 12.5% (2/16) | **62.5% (10/16)** |
| `required` right when named | ≥ 75% | 2 of 2 | **30 of 33** |
| `required` on changes that need no QA | ≤ 10% | 0.0% | **0.0 / 0.0 / 5.9%** |
| Any level on changes that need no QA | ≤ 15% | 29.4% (5/17) | **17.6% (3/17)** |

Two targets are still missed: `required` recall (the 6 missed ones get `consider`, none is lost) and, by one change, any level on
changes that need no QA. File: `benchmark/results/20270101-step25.7_qa-holdout3.json`. In pipelines from the next release.

Read with care: the QA labels were made by Claude sessions, not by QA practitioners. On `qa_holdout2` both labels came from
the same session, which had seen its first labels, so the agreement (kappa 0.846) is likely higher than two independent
labellers would reach; the 3 disagreements on `qa_holdout` were settled by a separate session, not by a person. The
`qa_holdout2` numbers were measured before the 21.2 hotspot fixes (function names, fact locations), which only improved
where hotspots point; the dev reference above includes them.

## 4. Honest limits

- **Area naming** misses the 0.80 target on four of five hidden sets (0.68-0.79) and is 0.800 on the practice set. Showing
  the model the code around a change was built and measured (step 10): no gain, so it is off.
- **Most "risky" benchmark cases are fixes, not mistakes:** 209 of the 353 risky cases are real advisory fixes; the rest are
  reversed fixes (88) and planted changes (56) that we made. No case is a developer's real hole-opening commit yet.
- **A re-run can lower the verdict:** each run assesses again; on 5 of 84 practice cases labelled `high` or more, review is
  required in some runs only.
- **"Policy tests selected" is not proof a test was needed** (section 3.2): only Bandit and Semgrep have a tool-run measure.
- **Hidden-set numbers were measured with case names shown** (section 3.1) and are likely a little high; every hidden set
  is now used, so later changes can only be measured on the practice set.
- **Savings measured by replay:** the 74% fewer runner-minutes and the 384 of 450 skipped client jobs come from replays
  (14.2, 14.3); selection is enforced from v0.3.1. It ran on four live pull requests of our own client demo (27 Dec); it has not yet
  run in a real client's repository.
- **Runtimes are measured on small projects:** large repositories scan longer, so minutes saved in absolute terms grow
  but the percentage will differ.
- **Required reviewers** need a public repository or GitHub Enterprise, and a PR's author cannot approve it. The client
  demo has one account, so the approval step itself is not shown live yet.
- Labels of the newest cases and several steps were done by one person's session and still need a second reviewer.
- **Client design:** job selection is enforced from v0.3.1 on GitHub and, from v0.3.5, on GitLab. The
  two-user access test, which is needed in about one change in five on the practice set, has no off-the-shelf client tool
  to stand in for it.
- **GitHub first** for the client design: the GitLab adapter ran on a self-hosted GitLab 19.7 (28 Dec, rules only), not yet on
  GitLab.com; Azure DevOps and Jenkins are not built.
- **The nightly dependency fixes still install and test the project inside our container** (Python and Node only).
  Plan step 15, proposed, moves that into the client's own CI.
- **Manual QA** finds 10 of 16 changes that require a tester (the other 6 get `consider`) and flags 3 of 17 that need none
  (`qa_holdout3`); its labels come from Claude sessions, and all three QA hidden sets are now used.
- **The offline pack's age is shown, not enforced**, and the merge check reads Python and JS / TS only.

## 5. Rules we kept

- Public open-source and intentionally vulnerable apps only; no customer code or data anywhere.
- **Model size:** the current engine uses 31B + 27B = 58B, within the 350B limit with no exception (GLM-4.7, 355B, was
  used until 22 Nov with management's approval).
- Tuned on the practice set only; hidden sets scored only at agreed milestones, never tuned on; 3 passes per model result
  (a one-pass run is only exploratory and never a result).
- Budget: every run's exact cost is recorded in its result file; a full 3-pass practice-set run (263 cases) with the
  current models costs about $1.4; one pull request about $0.002.

## 6. Where everything is

| What | Where |
|---|---|
| Setup guide | [docs/setup-guide.md](setup-guide.md) |
| Every step, result and result file | [docs/accuracy-plan.md](accuracy-plan.md) (progress log), CLAUDE.md section 6 |
| Benchmark, labels, scorer | `change-intel/benchmark/` (`score.py`, `README.md` labelling guide, `results/`) |
| Hidden-set results | `benchmark/results/20261122-switch-holdout_*` (original, holdout2), `20261122-step12.5-holdout3_*`, `20261123-112821_..._holdout4.json`; GLM-4.7: `20261121-final-holdout_...` |
| Current-engine results | `benchmark/results/20261212-step18_openrouter-gemma-4-31b-it+qwen3.8-27b_no-case-id_3pass.json` (current reference), `20261212-step18_none.json`, `feature_pack/results/20261122-101247_...` |
| Demo runbook | `change-intel/demo/REHEARSAL.md` |
| Client design | [docs/decision-maker-integration.md](decision-maker-integration.md), `change-intel/ci/README.md` ("The client's own security jobs") |
| Engine image and releases | [docs/engine-image.md](engine-image.md) ("Releases") |
| Manual QA results | `benchmark/results/20261214-step20.5_*` (`qa_holdout2`), `20261214-step19.6_*` (`qa_holdout`), `20261214-step21.2_*` (practice set); guide `change-intel/benchmark/qa_cases/README.md` |
| Client selection results | `benchmark/results/20261203-step14.2_client-replay.json`, `20261203-step14.3_advisory-replay.json` |
| Latest handover (3-5 Dec) | [docs/archive/handover-2026-12-05.md](archive/handover-2026-12-05.md) |
