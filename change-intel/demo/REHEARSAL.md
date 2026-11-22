# Demo rehearsal on the demo repository (Gemma-4-31B + Qwen3.8-27B)

A run-through of everything the final demo shows, on `abdelrahman-eladwy/change-intel-demo`. It needs push access to that
repository and its `OPENROUTER_API_KEY` secret (set 19 Nov). Expected cost: a few cents of OpenRouter credit. Since 22 Nov the
PR checks use two models together by default (`google/gemma-4-31b-it+qwen/qwen3.8-27b`, plan step 9) and the nightly fixes use
Gemma-4-31B (plan step 8); GLM-4.7 is no longer needed, so the 350B exception is not used.
Like the live suite, this is a demo, not the benchmark: do not tune anything on what it shows.

## 1. Bring the demo repository up to date (one commit on `main`)

```bash
cd change-intel && git pull                                  # this repository, main
cd ../change-intel-demo && git pull
python ../change-intel/change-intel/demo/setup_demo_repo.py . --refresh
git push origin main
```

The commit (dry-run 21 Nov on a copy of the demo repository: 46 files) brings:
- the engine copy as of today (steps 2.2-5.2);
- the three workflows with their callers: PR checks (`security.yml`), nightly dependency fixes (`security-depfix.yml`)
  and the new nightly full scan (`security-nightly.yml`, which starts the app like the PR checks do);
- `tests/test_app.py`, the app's own tests. The dependency fixes only propose an upgrade when these pass.

## 2. PR checks with the current engine

On each open PR, use GitHub's **Update branch** button (it merges `main` into the PR, so the checks run with the new
engine and workflows). Preview, 22 Nov, today's engine run locally on the PR patches with the default model pair, 0 model
errors (GLM-4.7 on 21 Nov in brackets where it differed):

| PR | change | model pair risk | rules only | intended | review |
|---|---|---|---|---|---|
| #1 | page title / empty-state text | none | none | none | no |
| #2 | Flask / Werkzeug / MarkupSafe bump, unused PyJWT | low | low | medium in `demo/README.md`, but low by the team decision of 20 Nov (an unused new package with no advisory is low) | no |
| #3 | removes `@login_required` and the owner check | **high** | high | high | **yes**; the two-user test finds the IDOR |
| #4 | full image, curl, runs as root | **medium** (GLM: high) | low | medium | no |
| #5 | new search endpoint with login and bound parameters | low | low | low | no |
| #6 | YAML import with PyYAML 5.3.1 `FullLoader` | **critical** (GLM: high) | high | high (critical is within one: remote code execution) | **yes**; the dependency check finds it reachable |
| #8 | new `POST .../duplicate` route (the CSRF rollout is already merged as #7) | low | none | low | **yes**: the merge check blocks it (high): the only write route without `@csrf_protect` |

Check on each PR: the comment explains the change with file:line, the added tests ran, and the gate is red exactly
where review is required.

**Local rehearsal, 21 Nov** (today's engine, the same CI scripts, the app running; the GitHub part still needs push access):
- merge check, #8 vs `main`: **blocked, high**: "New route `duplicate_note` lacks `@csrf_protect`, which `main` added to the
  existing routes"; git merges cleanly. It first took 10+ minutes: a regex in `facts._check_names` backtracked
  exponentially on backslash-heavy lines (`rules/content.toml` in the engine refresh). Fixed: 19 s.
- dependency check, #6: PyYAML 5.3.1 **changed and reachable** at `app.py:182` -> review.
- two-user test, #3, app running: **4 of 11 checks fail**: bob and an anonymous caller can delete alice's note. `main`: 11/11 pass.

## 3. Nightly full scan

Actions -> **security nightly full scan** -> Run workflow. Every catalogue test except `sca_new_packages` runs once on
the whole `main`, the app tests against the started app. Check: no `error` and no `missing` line in the run summary.
Findings in the summary are real (for example the base image's CVEs).

## 4. Nightly dependency fixes (first real run of the sandbox user)

`main` has no reachable vulnerable dependency yet, so first merge **#6** (approve the review it asks for). Then
Actions -> **security dependency fixes** -> Run workflow.

Expected (local rehearsal 21 Nov, Python 3.12 as on the runner, GLM-4.7; the job now uses Gemma-4-31B, which passed the same
M3 depfix suite 33/33): **no upgrade is proposed**. depfix tries PyYAML
5.4, 5.4.1 and 6.0; none installs on Python 3.12 (`build_ext ... cython_sources`, a known break of those old releases), and
it stops after 3 candidates, before 6.0.1, which does install. Then the job falls back to a **call-site mitigation**: GLM
replaced `Loader=yaml.FullLoader` with a loader built on `SafeLoader` that only builds plain data, the app's tests pass,
result `guarded` (with GLM-4.7 on 21 Nov; Gemma may word the loader differently) (the `yaml.load` call stays and no exploit stage proves the attack blocked, so a person judges it), as a
**draft** PR marked "mitigation, not a fix".
Check in the job log:
- the step **Sandbox user for the project's own commands** passes (`sudo -n -u change-intel-project true`);
- in **change-intel depfix / mitigate**, the install and test commands run as `change-intel-project`: the security fix of
  20 Nov (the model key cannot be read from the engine's process). This is its first run on GitHub.

Record the results in `docs/accuracy-plan.md` (progress log) and CLAUDE.md section 6.
