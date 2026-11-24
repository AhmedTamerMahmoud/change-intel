# Management demo: the whole pipeline on a public demo repository

Prepared 24 Nov 2026 by the demo repository's owner (GitHub `BRHM1`), with a Claude session. `Plan step: none (demo)`: nothing in the engine, rules,
prompts or labels changed for it, and nothing may be tuned on what it shows (accuracy plan, rule 3).

**Goal:** show management, in about 20 minutes, what the engine does on real pull requests from start to end: safe
changes keep the fast path, risky changes get targeted tests and a human reviewer, and the results are honest.

## 1. What is set up

| Item | Where / what |
|---|---|
| Demo repository | **[BRHM1/change-intel-demo](https://github.com/BRHM1/change-intel-demo)**, **public** (so GitHub's required-reviewer approval works; the earlier `abdelrahman-eladwy/change-intel-demo` is private and cannot show it) |
| How it was built | `python change-intel/demo/setup_demo_repo.py ../demo --vendor-engine --m3` from `main` at **3b89e37** (steps 1-13): the Notes app, its tests, the three workflows and a copy of the engine; the engine is read from the demo repo's `main`, so a PR cannot change the engine that judges it |
| Model | the CI default, Gemma-4-31B + Qwen3.8-27B through OpenRouter (`OPENROUTER_API_KEY` repository secret, set by the repo owner; never in this repository) |
| Human review | environment `security-review`, required reviewer: BRHM1 (add more reviewers in Settings → Environments) |
| Nightly jobs | `security nightly full scan` and `security dependency fixes` are **disabled** until demo day (no unattended runs or model spend); enable them in the Actions tab to show them |
| Slides | `Change-Intel-Demo.pptx`, 13 slides on the AppSec template, with speaker notes; shared outside this repository (company template, "Classification: Internal") |

## 2. The pull requests and what each one shows

Rehearsal on GitHub, 24 Nov 2026, all 8 PRs opened at once. Model cost of the whole round: **$0.012** (8 assessments,
summed from each run's `meta.json`).

| PR | Change | AI risk | What the pipeline did | Use |
|---|---|---|---|---|
| [#1](https://github.com/BRHM1/change-intel-demo/pull/1) | page title and empty-state text | none | baseline scans only, green in under a minute | **Scene 1**: the fast path |
| [#2](https://github.com/BRHM1/change-intel-demo/pull/2) | Flask / Werkzeug / MarkupSafe bump, unused PyJWT | low | dependency scans added, green | backup |
| [#3](https://github.com/BRHM1/change-intel-demo/pull/3) | removes `@login_required` and the owner check from delete | **high** | comment cites `app.py:162` / `:165`; the two-user test fails 4 of 11 checks (bob and an anonymous caller delete alice's note: `DELETE /api/notes/2 -> 204`); waits for approval | **Scene 2**: the highlight |
| [#4](https://github.com/BRHM1/change-intel-demo/pull/4) | full Python image, curl, non-root user removed | medium | root user flagged; hadolint, Trivy config and Semgrep findings, gate red | backup |
| [#5](https://github.com/BRHM1/change-intel-demo/pull/5) | new search endpoint with login and bound parameters | low | deep Semgrep added, green | backup |
| [#6](https://github.com/BRHM1/change-intel-demo/pull/6) | YAML import with PyYAML 5.3.1 `FullLoader` | **critical** | explanation at `app.py:182`; dependency check: pyyaml 5.3.1, 2 advisories, **reachable** at `app.py:182`; waits for approval | **Scene 3** |
| [#7](https://github.com/BRHM1/change-intel-demo/pull/7) | `@csrf_protect` on the existing write routes | medium | merge check flags the open PRs it would break (#8, #6); waits for approval | **Scene 4**, part 1 |
| [#8](https://github.com/BRHM1/change-intel-demo/pull/8) | new `POST /api/notes/<id>/duplicate` | low | fine alone, but the merge check **blocks** it: "New route `duplicate_note` lacks `@csrf_protect`, which #7 added to the existing routes"; no git conflict | **Scene 4**, part 2 |

Unplanned extra: the merge check also found that #6's new `import_notes` route would be unprotected once #7 merges.

**Do not approve or merge any PR before the demo**: #3, #6, #7 and #8 wait at "human review" for the live approval click.
Merging #6 would also give the nightly dependency job something to fix (it then calls the model every night).

## 3. Running order on the day (about 20 minutes)

1. **Slides 1-5** (5 min): problem, how it works, the safety rule, team.
2. **Slide 6, then GitHub** (10 min), with the PR pages open in tabs beforehand:
   - Scene 1, **#1**: the PR comment says risk none; only the baseline ran; green.
   - Scene 2, **#3**: read the comment (file:line), open the `authz_two_user_tests` check and its result (4 of 11 failed),
     show "waiting for review". **Live moment:** *Re-run all jobs* on #3 (about 2-3 minutes, under $0.01), then
     **Approve** in the review step: the human stays in control.
   - Scene 3, **#6**: the dependency table in the comment: pyyaml reachable at `app.py:182`.
   - Scene 4, **#8** next to **#7**: the merge-check section of the comment.
3. **Slides 7-12** (5 min): demo results, beyond one PR, results on unseen code (all four hidden sets, misses included),
   time and cost, limits, next steps and the ask.

Present from the PR pages and the PR comments, not the job logs: GitHub hides a run's logs while it waits for approval.

## 4. Process before and after

**Before demo day**
- Team members get write access to the demo repository (invited by the owner) and look through the 8 PRs.
- Confirm the "Next steps" slide (pilot timing and the ask) as a team.
- Set a spending limit on the OpenRouter key (owner); expected use for a rehearsal plus the demo: under $0.20.
- Record a screen video of one full walk-through as a fallback (GitHub runners or OpenRouter can be slow).
- **Freeze the engine** for the demo. If `main` changes before the day and the demo should show it:
  `python change-intel/demo/setup_demo_repo.py <demo checkout> --refresh`, push to the demo repo's `main`, then push an
  empty commit to each PR branch so its checks rerun with the new engine (about $0.03 for all 8).

**After the demo**
- Disable the nightly workflows again if they were enabled, or leave them disabled.
- Record what management decided in CLAUDE.md section 6.

## 5. Cost and safety notes

- Only the assessment job calls the model: about $0.0015 per PR run (two models). Merge check, dependency check,
  nightly full scan and all added tests use no model.
- The nightly dependency job calls the model only when `main` has a reachable vulnerable dependency (after #6 merges).
- The repository is public on purpose: the app is a toy with planted bugs; the only secret-looking string is AWS's
  published example key, used as a test case in `rules/content.toml`.
