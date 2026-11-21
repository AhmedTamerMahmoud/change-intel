# Demo rehearsal on the demo repository (GLM-4.7)

A run-through of everything the final demo shows, on `abdelrahman-eladwy/change-intel-demo`. It needs push access to that
repository and its `OPENROUTER_API_KEY` secret (set 19 Nov). Expected cost: a few cents of OpenRouter credit.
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
engine and workflows). Preview, 21 Nov, the same engine and GLM-4.7 run locally on the PR heads, 0 fallbacks:

| PR | change | GLM-4.7 risk | rules only | intended | review |
|---|---|---|---|---|---|
| #1 | page title / empty-state text | none | none | none | no |
| #2 | Flask / Werkzeug / MarkupSafe bump, unused PyJWT | low | low | medium in `demo/README.md`, but low by the team decision of 20 Nov (an unused new package with no advisory is low) | no |
| #3 | removes `@login_required` and the owner check | **high** | high | high | **yes**; the two-user test finds the IDOR |
| #4 | full image, curl, runs as root | high | low | medium (high is within one, on the safe side) | yes |
| #5 | new search endpoint with login and bound parameters | low | low | low | no |
| #6 | YAML import with PyYAML 5.3.1 `FullLoader` | **high** | high | high | **yes**; the dependency check finds it reachable |
| #8 | CSRF check on every write route | low | none | low | no |

Check on each PR: the comment explains the change with file:line, the added tests ran, and the gate is red exactly
where review is required.

## 3. Nightly full scan

Actions -> **security nightly full scan** -> Run workflow. Every catalogue test except `sca_new_packages` runs once on
the whole `main`, the app tests against the started app. Check: no `error` and no `missing` line in the run summary.
Findings in the summary are real (for example the base image's CVEs).

## 4. Nightly dependency fixes (first real run of the sandbox user)

`main` has no reachable vulnerable dependency yet, so first merge **#6** (approve the review it asks for). Then
Actions -> **security dependency fixes** -> Run workflow. Expected: a **draft** PR that upgrades PyYAML to a fixed
version with `tests/test_app.py` passing (or, if no upgrade verifies, a call-site mitigation marked "not a fix").
Check in the job log:
- the step **Sandbox user for the project's own commands** passes (`sudo -n -u change-intel-project true`);
- in **change-intel depfix / mitigate**, the install and test commands run as `change-intel-project`: the security fix of
  20 Nov (the model key cannot be read from the engine's process). This is its first run on GitHub.

Record the results in `docs/accuracy-plan.md` (progress log) and CLAUDE.md section 6.
