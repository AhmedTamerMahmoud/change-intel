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
| Slides | `Change-Intel-Demo.pptx`, 15 slides on the AppSec template, with speaker notes; shared outside this repository (company template, "Classification: Internal") |

## 2. How it works

### What triggers the agent

The demo repository's `.github/workflows/security.yml` runs on every pull request event GitHub sends:

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
```

So the pipeline, agent included, starts when a PR is **opened**, **updated** (a new commit pushed to its branch), **reopened**
or marked ready for review, and by hand with **Re-run all jobs** on the PR's Checks tab. Nobody calls the agent directly: it
is part of the PR's normal checks, on a fresh GitHub runner. To trigger it on a brand-new change, push any commit to a PR
branch (GitHub's web editor is enough).

### The agent is one step that steers the later steps

```
PR opened / updated
  |
  +- plan          the base branch and the other open PRs
  +- baseline      Semgrep + Trivy + Gitleaks: always, the agent cannot touch them
  +- assess        THE AGENT: reads the PR's diff, calls the AI, the guard enforces "only add, never remove"
  |                -> assessment.json: risk level + the extra tests this change needs
  +- merge-check   this PR against main and against up to 5 other open PRs (rules, no AI)
  +- dependencies  is a vulnerable library in this PR really called by the code? (rules, no AI)
  +- comment       the PR comment: risk, explanation with file:line, chosen tests
  +- added-tests   only the tests the agent chose (the app is started when a test needs it)
  +- human-review  only at high risk: waits until a reviewer approves
  +- gate          the final green / red check that decides whether the PR can merge
```

The agent is the pipeline's **decision point**: the pipeline is no longer fixed, the agent shapes it per change. For #1 it
said "none, no extra tests" and the run stayed short; for #3 it said "high, add the two-user and session tests" and the run
grew those jobs and stopped for review.

### What the agent evaluates, and what it does not

| It reads | It does not read |
|---|---|
| the PR's diff: lines added and removed | the pipeline run itself, or other jobs' results |
| facts about the change: files, languages, libraries, routes | its own output or performance |
| the rule signals (e.g. "a login check was removed at `app.py:162`") | |

It decides once, before the extra tests run, and never sees whether they pass: that is the gate's job. It evaluates the
**code change**, not the pipeline that runs it.

When a PR changes the pipeline's own files (`.github/workflows/...`), the agent assesses that like any other change (area
CI/CD pipeline; actionlint and zizmor are added). Even then the PR cannot change how it is judged: the engine and the guard
come from the demo repository's `main`, not from the PR, and the guard only lets the AI add tests or raise risk.

### Why 8 pull requests

They are not real development work: `setup_demo_repo.py` made each branch from a prepared patch, and **each PR is one
scenario that shows one capability**: #1 safe changes stay fast; #2 dependency changes get dependency scans; #3 a real
security bug is caught *and proven* (the two-user test logs in as another user and deletes someone else's note); #4
container changes get container scans; #5 new routes get API scanning; #6 a vulnerable library is checked for whether its
vulnerable code is really used; #7 + #8 a bug that exists only when two PRs combine. Together they show the whole range:
the agent doing nothing when nothing is needed, and the right extra test when something is.

**#7 and #8 must be open at the same time.** #7 adds CSRF protection to every write route; #8, written in parallel, adds a
new write route without it. Each is fine alone and git sees no conflict, but merged together the new route is unprotected.
The merge check compares a PR with the other *open* PRs, so both stay open until the demo.

## 3. The pull requests and what each one shows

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

## 4. Running order on the day (about 20 minutes)

1. **Slides 1-5** (5 min): problem, how it works, the safety rule, team.
2. **Slide 6, then GitHub** (10 min), with the PR pages open in tabs beforehand:
   - Scene 1, **#1**: the PR comment says risk none; only the baseline ran; green.
   - Scene 2, **#3**: read the comment (file:line), open the `authz_two_user_tests` check and its result (4 of 11 failed),
     show "waiting for review". **Live moment:** *Re-run all jobs* on #3 (about 2-3 minutes, under $0.01), then
     **Approve** in the review step: the human stays in control.
   - Scene 3, **#6**: the dependency table in the comment: pyyaml reachable at `app.py:182`.
   - Scene 4, **#8** next to **#7**: the merge-check section of the comment.
3. **Slides 7-10** (4 min): demo results, beyond one PR, **how we know it works on new code** (the proof, and rules
   alone vs rules + AI), results on unseen code (all four hidden sets, misses included).
4. **Slide 11, the live challenge** (3 min): management picks a fresh fix, the agent assesses it live (section 5).
5. **Slides 12-14** (2 min): time and cost, limits, next steps and the ask.

Present from the PR pages and the PR comments, not the job logs: GitHub hides a run's logs while it waits for approval.

## 5. Live challenge: a fix nobody has seen

The strongest proof that the engine works on data it was not tuned on: management picks a security fix published in the
last few days, from a project the benchmark never used, and the engine assesses it live. Script:
`change-intel/demo/live_challenge.py` (not the benchmark; nothing is tuned on what it shows).

**The morning of the demo** (from `change-intel/`, list only, free):

```bash
uv run python demo/live_challenge.py candidates --days 5 --limit 10
```

It lists reviewed GitHub advisories from OSV published in the last N days that link a fix commit on github.com, from
projects in no benchmark split, with at most 400 changed code lines. Do not run the engine on them before the meeting:
they must stay unseen. Put the list on screen.

**In the meeting**, for the advisory management picks (needs `OPENROUTER_API_KEY`; about $0.002 and 5-15 s per run):

```bash
uv run python demo/live_challenge.py run GHSA-xxxx-xxxx-xxxx
```

The engine gets **only the fix commit's code diff** (test and doc files dropped): no advisory title, no commit message,
no PR text, so it cannot read the answer. It prints the risk, change type, security areas, explanation with file:line,
the tests it would add, time and cost, and only then reveals the advisory (summary, severity, CWE) for comparison.

**Rehearsal, 24 Nov** (advisories published 23-24 Nov, not reused on the day): 3 of 4 caught.

| Advisory | Engine (from the code only) | Advisory |
|---|---|---|
| GHSA-2r3w-c2vx-fv5g, Xen Orchestra | **high**, authentication, review: "an attacker could provide an empty object instead of a string for the token" | critical, "Empty-object login token", CWE-287 |
| GHSA-j44m-77cc-p3cc, AVideo | medium, input_handling | OS command injection, CWE-78 |
| GHSA-9x82-4j54-863h, isomorphic-git | medium, input_handling | unbounded memory allocation (DoS), CWE-400 |
| GHSA-mqwm-5m85-gmcv, Gradle | **none** (missed) | repositories not disabled, untrusted artifacts, CWE-494 |

Frame it honestly before the first pick ("it catches about 9 in 10 on new code"), and take 2-3 picks so one miss does
not define the demo. The miss above is the hard kind: a 7-line build-configuration fix.

## 6. Process before and after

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

## 7. Cost and safety notes

- Only the assessment job calls the model: about $0.0015 per PR run (two models). Merge check, dependency check,
  nightly full scan and all added tests use no model.
- The nightly dependency job calls the model only when `main` has a reachable vulnerable dependency (after #6 merges).
- The repository is public on purpose: the app is a toy with planted bugs; the only secret-looking string is AWS's
  published example key, used as a test case in `rules/content.toml`.
