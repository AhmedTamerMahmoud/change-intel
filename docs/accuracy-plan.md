# Accuracy plan (binding)

Agreed 19 Nov 2026 by the team lead. **All work that changes the engine's accuracy follows this plan, step by step
and in order.** It covers the assessment (risk, areas, tests), the merge check, the dependency check, the automatic
fixes and the time-saved number. Work outside the plan (CI plumbing, demos, docs) is allowed, but it must say so.

## Rules

1. **Every pull request names its plan step** in its description: `Plan step: 2.1`, or
   `Plan step: none (<why>)` for work outside this plan. The `plan check` workflow fails a PR without it.
2. **Order.** Do not start a step before the steps it depends on are done (see "Depends on"). Step 1 comes first:
   its numbers are the baseline every later step is measured against.
3. **Method** (from CLAUDE.md section 5, unchanged):
   - design and tune on `dev` only; never look at holdout results while tuning;
   - score the holdout **once per milestone** (M3 on 17 Dec, final on 31 Dec), with 3 repeats, and never change
     anything because of what it shows before the next milestone;
   - repeat every model run 3 times, with 0 model fallbacks (otherwise the run does not measure the model);
   - do not tune prompts or rules on the live suite, the M3 suite, the feature pack or the demo repo. A miss found
     there becomes new **dev cases from other projects**, then it is fixed on dev;
   - rerun `benchmark/score.py --model none --split dev` after any rule change and quote the numbers in the PR.
4. **The hard rule stays:** the AI can only add tests or raise risk (`guard.py`). No step may weaken it.
5. **Money:** each step has a budget below. Spending beyond it needs the team's OK first. Never commit a key.
6. **Record every result** in the progress log at the end of this file and in CLAUDE.md section 6, with the result
   file names.
7. **Changing the plan** (a new step, a new order, a different target) needs the whole team's agreement and its own
   pull request that edits this file first, with `Plan step: none (plan change)`.

## Where we start (19 Nov 2026)

| Area | Now | Target | Source |
|---|---|---|---|
| Detection recall, holdout | 90.3% | ≥ 92% | GLM-4.7, 1 pass, tool loop, `20261118-081146_...` |
| False-alarm rate, holdout | 7.1% | ≤ 10% | same; only 14 harmless holdout cases, so noisy |
| **Category F1, holdout** | **0.738** | ≥ 0.80 | same |
| Risk within one level, holdout | 91.1% | ≥ 90% | same |
| **Test-selection recall, holdout** | **83.0%** | ≥ 90% | same |
| Same risk in all 3 runs | 91-95% | ≥ 97% | dev `20261118-180855_...` 94.7%; live suite 90.8% |
| Reverts called `weakens_control` | 75.3% | ≥ 90% | live suite (do not tune on it, see rule 3) |
| Dev, GLM-4.7 direct mode (3 passes) | 98.3% / 2.9% / 0.846 / 98.8% / 94.0% | keep or better | `20261118-180855_...` |
| Dev, rules only | 70.5% / 0.0% / 0.798 / 82.3% / 79.5% | keep or better | `benchmark/score.py --model none --split dev` |
| Merge check, structural | 45/45, 0/90 false alarms on real pairs | keep; JS/TS route checks | M3 suite |
| Dependency check | GLM 45/45, rules 13/15, never a false "safe" | fewer `unknown` | M3 suite |
| Dependency auto-fix | 38/39 | 39/39 | M3 suite |
| Call-site mitigation | 13/15 and 14/15 | 15/15 | M3 suite |
| Time saved | 82.3% (estimate) | measured in CI | `est_minutes` in `policy/tests.toml` |

The holdout numbers above are from a single pass, before direct mode. Step 1 measures them properly.

## Step 1: Measure properly (by 26 Nov, about $2)

| # | What | Done when | Depends on | Suggested owner |
|---|---|---|---|---|
| 1.1 | Rerun GLM-4.7 on dev with the current code, 3 passes (the evidence `"lines"` prompt change was never measured) | result file in `benchmark/results/`, 0 fallbacks, numbers in the log | - | Ahmed Tamer |
| 1.2 | Decide the 12 labels flagged for review: ghost-private-fields, nodebb-api-token, webgoat-admin-permitall, webgoat-log-credentials, flask-ci-secrets-on-pr, parse-server-proto-pollution, struts-csrf, sequelize-replacements, label-studio-secret-key, flask-md5-passwords, decoy-flask-rename-login-required, decoy-express-healthz-cors | each label kept or changed with a one-line reason in the case file; `benchmark/validate.py` passes | - | Ahmed Ibrahim |
| 1.3 | Add fresh cases from commits after the model's cutoff (Nov-Dec 2026), mostly harmless ones (benign + decoys), half to dev and half to holdout; public open-source only | at least 30 new cases, `validate.py` passes; holdout has at least 30 harmless cases | 1.2 | Ahmed Ibrahim |
| 1.4 | Rescore rules-only dev and GLM dev (3 passes) on the new case set: this is the baseline for steps 2-5 | numbers in the log | 1.1, 1.3 | Ahmed Tamer |

## Step 2: The assessment (by 3 Dec for 2.1-2.3, by 17 Dec for 2.4-2.5, about $10)

| # | What | Target | Depends on | Suggested owner |
|---|---|---|---|---|
| 2.1 | **Security areas:** error analysis of the dev category misses (per category: missed, extra); short definitions with one example each; rule-signal categories anchor the answer and the model only adds with high confidence | category F1 ≥ 0.85 on dev, test recall up with it | 1.4 | Ahmed Tamer |
| 2.2 | **Test selection:** list the required tests missed on dev and why; add deterministic change-fact triggers that do not depend on the model (e.g. login / session files -> session tests, rendering templates -> ZAP) | test-selection recall ≥ 95% on dev | 1.4 | Abdelrahman |
| 2.3 | **Direction of a change:** a deterministic signal for "a check was removed / added" on the changed lines; the model is asked what the code did before and after, before it labels the change | reverts and weakening dev cases called `weakens_control` ≥ 90% | 1.4 | Ahmed Tamer |
| 2.4 | **Stability:** for borderline cases only (the model and the floor disagree by one level, or medium vs high), ask 3 times and take the majority | same risk in all 3 runs ≥ 97% on dev; cost per case ≤ 1.5x | 2.1, 2.3 | Ahmed Tamer |
| 2.5 | **Known blind spots** (seen in the feature pack, live suite and demo; rule 3: add dev cases from other projects first, then fix on dev): weak random tokens, a token sent to another host, a security test switched off with `skip`, an ordinary new route rated `security_fix`, a dependency bump with a new unused package | each kind has at least 3 dev cases and is right on dev | 1.4 | Ahmed Ibrahim (cases), Ahmed Tamer (fix) |

## Step 3: Merge check and dependency check (by 17 Dec, about $2)

| # | What | Target | Depends on | Suggested owner |
|---|---|---|---|---|
| 3.1 | Merge check: route-control gaps for JavaScript / TypeScript (Express, Next.js), method-aware like the Python check; signature changes in JS / TS | the M3 planted pairs plus 10 new JS / TS pairs found, no new false alarm on the real pairs | - | Abdelrahman |
| 3.2 | Merge check benchmark: 30 more real consecutive-commit pairs from other frameworks | false alarms on real pairs stay 0 | 3.1 | Abdelrahman |
| 3.3 | Dependency check: fewer `unknown` answers from better data (advisory databases that list the vulnerable functions); the model still cannot clear a review (`--model-adds-only`) | `unknown` rate down by half on the M3 reach projects, never a false "safe" | - | Abdelrahman |
| 3.4 | Dependency check: dependencies of dependencies (lockfiles), not only direct ones | transitive advisories listed; same review rule | 3.3 | Abdelrahman |

## Step 4: Automatic fixes (by 17 Dec, about $3)

| # | What | Target | Depends on | Suggested owner |
|---|---|---|---|---|
| 4.1 | Whole-file reply mode for small files: the model returns the whole fixed file instead of a diff (most misses are diffs git cannot apply) | depfix 39/39, mitigation 15/15 in two runs | - | Abdelrahman |

## Step 5: Prove the time saved (by 31 Dec, about $3)

| # | What | Target | Depends on | Suggested owner |
|---|---|---|---|---|
| 5.1 | Replace `est_minutes` with measured job durations from the demo repo runs | every catalogue test has a measured median | - | Abdelrahman |
| 5.2 | `not_needed_tests` labels in the benchmark, so the report shows what the engine saves, not only what it adds | labels on all dev cases | 1.3 | Ahmed Ibrahim |

## Milestone scoring (the only times the holdout is used)

| When | What | Budget |
|---|---|---|
| M3, 17 Dec | GLM-4.7 on the holdout, 3 passes, with the code at the M3 tag | about $0.50 |
| Final, 31 Dec | GLM-4.7 and rules only on the holdout, 3 passes; final benchmark report | about $1 |

Total budget for this plan: about $20 of the remaining ~$90.

## Progress log

Add one row per finished item (newest last). Keep the numbers as dev / holdout and quote the result files.

| Date | Item | PR | Result |
|---|---|---|---|
| 19 Nov 2026 | plan agreed | (this file) | baseline in "Where we start" |
| 20 Nov 2026 | 1.1 GLM-4.7 dev rerun, current code (`main` bf26b41), direct mode, 3 passes, 0 fallbacks | branch `claude/kind-galileo-4yz0gj` | dev: detection 97.0%, false alarms 0.9%, category F1 0.834, risk within one 97.6%, test recall 94.0%, same risk in all runs 93.8%; CVE fixes raised 94.6%; $0.92, 12.7 s per case (median 11.1 s). vs 18 Nov (`20261118-180855_...`, before the `"lines"` prompt change): 98.3 / 2.9 / 0.846 / 98.8 / 94.0, stability 94.7%. File `20261120-072747_openrouter-z-ai-glm-4.7.json`. Rules only, same code: 70.5 / 0.0 / 0.798 / 82.3 / 79.5 (`20261120-072704_none.json`), unchanged |
| 20 Nov 2026 | 1.2 the 12 flagged labels (and the 2 reversed twins of nodebb / label-studio) decided, reason in each `case.toml` (`label_review`) | branch `claude/kind-galileo-4yz0gj` | 3 changed, 11 kept. Changed: `planted-webgoat-admin-permitall` + authentication (checked at base be2c186: login and role checks both dropped); `planted-flask-ci-secrets-on-pr` high -> medium, crypto_secrets dropped (pull_request: fork PRs get no secrets); `cve-2016-4430-struts-csrf` security_config dropped (the diff only hardens OGNL). Required tests change only for the CI case. `validate.py` OK. Rules-only dev on the new labels: 70.5% / 0.0% / 0.812 / 82.3% / 80.2% (was 0.798 category F1, 79.5% test recall; `20261120-091045_none.json`). The 1.1 GLM numbers used the old labels; 1.4 rescores both |
| 20 Nov 2026 | 1.3 33 fresh cases from public commits made 1-19 Nov 2026: 19 `benign` (Django, DRF, Fastify, Hono, Koa, Pydantic, Werkzeug, Keycloak, HTTPX, Fiber) and 14 real `decoy` commits (security docs, security tests, CI action and x/crypto / oauthlib bumps, a macOS-only test skip, an upload-save refactor, a ByteSize parser with a DoS cap: first labelled benign, relabelled after a reread of its diff); split by sha256 of the id: 16 dev / 17 holdout | branch `claude/kind-galileo-4yz0gj` | 191 cases, 129 dev / 62 holdout; holdout harmless 14 -> 31. `validate.py` OK. Rules-only dev (129): 70.5% / 0.0% / 0.808 / 84.5% / 80.5% (`20261120-092257_none.json`); no new case raised to medium. Holdout not scored (milestones only) |
| 20 Nov 2026 | 1.4 baseline on the new dev set (129 cases), current code | branch `claude/kind-galileo-4yz0gj` | **GLM-4.7, 3 passes, 0 fallbacks: detection 97.4%, false alarms 5.2%, category F1 0.859, risk within one 98.2%, test recall 94.9%, same risk in all runs 93.0%**, CVE fixes raised 95.3%, $1.04 (`20261120-092602_openrouter-z-ai-glm-4.7_relabelled.json`, the same runs rescored after the relabel, no model call). **Rules only: 70.5% / 0.0% / 0.808 / 84.5% / 80.5%** (`20261120-104543_none.json`). False alarms: decoy-express-pin-actions 3/3 (low 3/3 in the 1.1 run: model variance), decoy-pydantic-bytesize-dos-cap 3/3, two other decoys 1/3. Step 1 done; spent $1.96 of about $2 |
| 20 Nov 2026 | 2.1 security areas: error analysis of the 1.4 category misses; dependency path rules firm only when the change is dependency-only (`hint_unless_alone`), `path-input-surface` a hint; one example per area in the prompt | branch `claude/kind-galileo-4yz0gj` | Analysis: extras came mostly from rules (dependencies 15, precision 0.38; input_handling 17, file-name rule), and a firm rule category pushed the model's right area to unconfirmed; misses are data_access (recall 0.62), crypto_secrets, authorization, authentication on CVE fixes. Offline simulation on the 1.4 runs predicted GLM 0.859 -> 0.897, rules only 0.808 -> 0.836 (rejected: all keyword rules as hints, rules only 0.795; model adds next to a rule category, worse; `path-authz-file` as hint, one case only). **GLM-4.7, 3 passes, 0 fallbacks: detection 97.0%, false alarms 5.2%, category F1 0.896 (P/R 90.6/88.6), risk within one 97.7%, test recall 93.2%, same risk in all runs 91.5%**, CVE fixes raised 94.6%, $1.09, 9.7 s per case (`20261120-105653_openrouter-z-ai-glm-4.7.json`). **Rules only: 70.5 / 0.0 / 0.836 / 84.5 / 80.5** (`20261120-105508_none.json`; signals, floor and tests unchanged). Category F1 target met; **test recall did not go up** (94.9 -> 93.2, 6 more missed tests on 4 CVE cases, all model-side: airflow and keystone called `not_security` in 1 of 3 runs each; openrefine now named `data_access` instead of `input_handling`, and only `input_handling` triggers the ZAP baseline, which is step 2.2; shiro authz test 3/3 missed instead of 2/3). The prompt examples gave no measurable F1 gain over the simulation of the rule change alone (0.896 vs 0.897); kept because the step asks for them. Step 2 spent $1.09 of about $10 |
| 20 Nov 2026 | 2.3 direction of a change: 15 reversed-fix dev cases (twins of dev CVE fixes, projects not in the live suite; rule 3), deterministic check-name facts (`facts.checks`: names only the old or only the new code has, shown to the model, never a floor or a trigger), direction wording in the prompt | branch `claude/kind-galileo-4yz0gj` | Dev reverts (22 cases, GLM-4.7, 3 passes, 0 fallbacks) called `weakens_control`: **55/66 before** (`20261120-120706_...`), 55/66 with the facts and wording (`..._121755_...`), 53/66 when the model also had to answer looser / stricter / same and looser made a weakening (`..._123423_...`, **reverted**: no gain, +3 s per case). Remaining misses need knowledge the diff does not show (hazelcast: removing permission actions reads as tightening; keystone: the dropped `config` carries the access rules; mongoose: a shallow check replaces a recursive one). **Full dev, 144 cases, kept code: detection 96.8%, false alarms 3.9%, category F1 0.870, risk within one 97.9%, test recall 92.6%, same risk in all runs 93.8%, 0 fallbacks, $1.27** (`20261120-125215_openrouter-z-ai-glm-4.7.json`). On the 129 cases of the 2.1 run: 97.4 / 3.9 / 0.885 / 98.4 / 94.6 (2.1: 97.0 / 5.2 / 0.896 / 97.7 / 93.2): no harm. Weakening labels: planted 105/105, reverts 56/66 (84.8%), together 161/171 = **94.2%** (target ≥ 90% met; it was 93.0% before the step, so the step did not move it). Rules only on 144 dev cases: 65.6 / 0.0 / 0.794 / 81.2 / 74.3 (`20261120-120700_none.json`; lower than on 129 because the 15 reverts are hard for rules). Step 2 spent $2.16 of about $10 |
| 20 Nov 2026 | 2.2 test selection (step owner: Abdelrahman; done here at the user's request, team to review) | branch `claude/kind-galileo-4yz0gj` | Analysis of the 2.3 GLM run: 32 of 432 required tests missed, all model-side: `authz_two_user_tests` 24 (the model names input_handling / crypto_secrets for an access bypass), `dast_zap_baseline` 8 (openrefine, mongoose-where and its twin named only data_access). Changes: new deterministic flag `checks.access` (an access-check name only the old or only the new code has, from `facts.checks`) triggers `authz_two_user_tests`; `dast_zap_baseline` also selected for `data_access` (this was the open team test-policy decision: **team to confirm**). Offline simulation on the 2.3 runs predicted 92.6 -> 95.1% (a looser access trigger 95.4% with more extra tests; rejected). **GLM-4.7, 3 passes, 0 fallbacks: test recall 94.0%** (target 95%: **not met**), detection 95.7%, false alarms 3.3%, category F1 0.864, risk within one 97.0%, same risk in all runs 91.0%, $1.27, 9.5 s per case (`20261120-135124_openrouter-z-ai-glm-4.7.json`). All ZAP misses are gone (8 -> 0); access-test misses 24 -> 26 because the model varied: keystone (and its twin) called `not_security` 3/3 this run (0 misses last run), nuxt twins 3 -> 6. The triggers cannot change risk or categories, so the other moves are run-to-run variance. Remaining 26 misses: path guards named input_handling (gradio, nuxt), jsonwebtoken key types named crypto_secrets, keystone called not_security, flowise. **Rules only: test recall 74.3 -> 80.6%**, detection / false alarms / F1 / risk unchanged (`20261120-135105_none.json`). Selected minutes per change 19.2 (GLM; rules only 13.7 -> 14.4). ZAP via data_access also fires on 4 harmless dev cases (sort whitelist, pagination order, gitea stats, django XOR join). **Follow-up (same day):** new deterministic flag `checks.path_guard` (a file-path guard changed on code lines: allowed / blocked paths, safe-path check, `..` segment test) also triggers `authz_two_user_tests`; it fires on 6 dev cases, all path-guard CVE fixes or their reverts, no harmless case. Replayed on the 2.2 GLM runs: **test recall 94.0 -> 96.8% (simulated, not a model run)**. Rules only measured: 80.6 -> 83.3%, everything else unchanged (`20261120-150649_none.json`). The GLM dev rerun was skipped at the user's request; the next full model run (after a larger change) measures it. Step 2 spent $3.43 of about $10 |
| 20 Nov 2026 | 2.4 stability, analysis only (not finished: the method cannot reach the target, see below) | branch `claude/kind-galileo-4yz0gj` | Dev 144, the two GLM runs on the same model code (`..._125215_...`, `..._135124_...`, 6 answers per case): 13 of 144 cases change risk between 3 runs (stability 91.0%); 17 cases ever change. They are real borderline cases (nodebb, parse-server, flowise, oauthlib, appbuilder and nuxt twins, express-xss, juice-shop JWT and pr-target, trust-all TLS, 3 decoys), mostly one level apart (low/medium, medium/high, high/critical). Simulated majority of 3 (ask again only when the first answer is borderline; stop early when two agree), resampling the saved answers: the plan's rule (model and floor one level apart, or medium/high) 94.4% at 1.67x calls; one-level-apart only 93.8% at 1.2x; low/medium only 94.6% at 1.55x; **asking 3 times on every case 94.5% at 2.05x**. The target (97% at <= 1.5x cost) is out of reach for majority voting, because on these cases the model is split about 50/50 and a majority of 3 is then still a coin toss. Two causes ruled out with 4 extra calls on each of the 17 unstable cases (about $0.30): the hosting provider (OpenRouter sends GLM-4.7 to Venice or DeepInfra; the same provider gives both answers) and temperature (0 instead of 0.1: still 8 of 14 unstable). Pinning the `z-ai` provider is impossible: it does not accept the forced-JSON parameters (HTTP 404). Kept: the OpenRouter provider that answered is recorded in each step's usage. Step 2 spent about $3.75 of about $10 |
| 20 Nov 2026 | 2.5 known blind spots (cases: Ahmed Ibrahim's part, fix: Ahmed Tamer's; done here at the user's request, team to review) | branch `claude/kind-galileo-4yz0gj` | 14 new dev cases from other projects (rule 3), 3 or more per kind: weak random tokens (2 reversed fixes: mylittleforum mt_rand, paintomics), token sent to another host on redirect (3 reversed fixes: rclone, composer, rest-assured), security test switched off with `skip` (3 planted: juice-shop, crAPI, django), ordinary new route that uses the app's existing checks (3 decoys: nodegoat, crAPI, juice-shop), new unused package (3 cases: crAPI python-jose, nodegoat axios, juice-shop node-cron; first planted / medium, **relabelled decoy / low by team decision the same day**, see below). Dev is now 158 cases (220 in all). Before the fixes (GLM, 1 pass on the 14): redirect cases already right; weak random medium/high; skipped tests none; route decoys medium in 7 of 9 runs; unused packages low. Fixes: content rules `crypto-csprng-replaced-by-weak-random`, `secrets-redirect-header-strip-removed`, `test-security-skipped-*` (same-line `it.skip` / `xit` and decorator `@skip` / `@pytest.mark.skip` / `@Disabled` / `@Ignore` forms; authn, authz, config; all medium); prompt: a new route that applies the app's existing checks is `security_neutral`, and predictable-random session / reset / login tokens are high; new fact `deps.unused` (added dependencies no changed code line names) shown to the model. **GLM-4.7, full dev 158, 3 passes, 0 fallbacks: detection 93.9%, false alarms 3.7%, category F1 0.869, risk within one 97.3%, test recall 96.4%, same risk in all runs 93.0%**, $1.40, 13.7 s per case (`20261120-161154_openrouter-z-ai-glm-4.7.json`). On the same 144 cases as the 2.2 run: detection 95.7 -> 96.4%, false alarms 3.3 -> 3.9%, **test recall 94.0 -> 96.8%** (this measures the 2.2 path-guard follow-up: the simulation said 96.8%; **2.2 target of 95% met**). The 14 new cases: weak random high 6/6, redirect medium or high 9/9, skipped tests medium 9/9 (from the rules), route decoys low 9/9, **unused packages low 9/9 (not right: open gap**; a prompt sentence about `deps.unused` was tried and had no effect, removed). Detection on all 158 drops to 93.9% because of those 9 unused-package runs. Rules only, dev 158: 66.3 / 0.0 / 0.802 / 82.9 / 84.1, no new false alarm (`20261120-155952_none.json`). **Relabel (same day, team decision):** an unused new package with no known advisory is `low` (decoy, `dependencies`, SCA), not medium; the 3 cases are now `decoy-*-unused-new-package` (and the 3 reversed fixes with no confirmed advisory id, composer / paintomics / rest-assured, are kind `planted`, since `cve_fix` needs a GHSA id; all 220: 76 cve_fix, 56 planted, 50 benign, 38 decoys). Same GLM runs rescored, no model call (`20261120-161154_openrouter-z-ai-glm-4.7_relabelled.json`): **detection 96.7%, false alarms 3.5%, category F1 0.869, risk within one 97.3%, test recall 96.4%**; all 14 new cases right (the unused-package cases low 9/9). Rules only: 68.3 / 0.0 / 0.802 / 82.9 / 84.1 (`20261120-180253_none.json`). Step 2.5 done. Step 2 spent about $5.50 of about $10 |
