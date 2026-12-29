# CI integration (workstream C)

Runs the Security Change Intelligence Engine on every pull request in GitHub Actions:
mandatory baseline scans always, `change-intel assess` for the security view, the tests the
assessment adds, a human-review gate for risky changes, and one required status check.

```
pull_request
  ├─ plan ──────────────┬─ baseline (matrix: sast_semgrep, sca_trivy, secrets_gitleaks)   always
  │  trusted engine ref │
  │  baseline list      ├─ assess ── change-intel assess → assessment.json (artifact)
  │                     │            matrix.py → added tests; render_comment.py → comment.md
  │                     │            guard_check.py (baseline intact)
  │                     ├─ merge-check ── this PR vs the base branch now + other open PRs (rules only)
  │                     └─ dependencies ─ direct and (lockfiles) transitive dependencies with advisories + reachability (reach --all)
  │                         ├─ comment       one PR comment (assessment + merge + dependencies), updated in place
  │                         ├─ added-tests   matrix of the added tests (ZAP, authz, Checkov, ...)
  │                         └─ human-review  environment approval when the assessment, the merge check
  │                                          or the dependency check requires it
  └──────────────────────────── gate         guard + every result + reports + approval → pass / fail

schedule (nightly, separate workflow change-intel-depfix.yml)
  plan ── reach --all on the default branch → vulnerable dependencies the code reaches
  fix (matrix, read-only) ── depfix (smallest safe upgrade, verified by your tests) or mitigate (call sites)
  propose (write, runs no project code) ── one DRAFT pull request per fix; never merged
```

## Files

| File | What |
|---|---|
| `github/change-intel.yml` | reusable workflow (`on: workflow_call`); copy it to `.github/workflows/` of the repo that runs it |
| `github/example-caller.yml` | the `pull_request` workflow that calls it (inputs, secrets, permissions) |
| `matrix.py` | assessment.json + `policy/tests.toml` → GitHub Actions matrix. Baseline always in, unknown ids dropped, policy re-applied |
| `render_comment.py` | the PR comment (Markdown). Untrusted text is escaped: no HTML, links, images, @mentions, `#123` refs, table breaks |
| `guard_check.py` | fails if a baseline test is missing from the catalogue, the assessment, the matrix or the results |
| `gate.py` | final check: guard + every selected test passed + reviewer approved (when required) |
| `run_assess.py` | runs `change-intel assess`; picks the model; writes a fail-closed fallback (every catalogue test, human review) if the engine breaks |
| `run_merge.py` | runs `change-intel merge-check` for this PR vs the base branch now and vs other open PRs → `merge.json` + a comment section. A finding >= medium requires review; fails closed on the base pair |
| `run_deps.py` | runs `change-intel reach --all --changed-since BASE --model-adds-only` (the model may add evidence, never clear a review; the advisories' fix commits are fetched from GitHub and the installed versions from the registries, plan step 3.3) → `dependencies.json` + a comment section. A dependency this PR adds or changes, direct or transitive (from the lockfiles, plan step 3.4; transitive ones are `unknown` unless the project calls the vulnerable API itself), that has an advisory and is reachable (or unknown) requires review; pre-existing ones are listed only. Fails closed when the PR touches a manifest |
| `github/change-intel-depfix.yml` + `github/example-depfix-caller.yml` | nightly dependency fixes (below) |
| `github/change-intel-nightly.yml` + `github/example-nightly-caller.yml` | nightly full scan: every test on the whole repository (below); `full_scan_base.py`, `nightly_summary.py` |
| `run_depfix.py` | nightly: `plan` picks the packages, `fix` runs `change-intel depfix`, else `mitigate` |
| `propose_fix.py` | nightly: checks each produced patch again, pushes a branch and opens a DRAFT PR; runs no project code |
| `run_test.py` | runs one catalogue test by id → `reports/<id>/result.json` (`passed`, `findings`, `not_applicable`, `skipped`, `error`). A selected app test that the repo has not configured (no app, no `authz.toml`) is `skipped`, which fails the gate unless `allow-skipped` |
| `install_tools.py` + `tools.lock.toml` | installs pinned scanners; binaries are SHA-256 checked before they run |
| `authz/two_user.py` | two-user access-control harness ([authz/README.md](authz/README.md)) |
| `ci_common.py` | shared: catalogue loader, assessment checks, the selection rule |
| `sast/changed_scan.py` | runs a SAST tool on the files a change touched and keeps only findings on added lines (used by `sast_bandit`; tokens `@FILES@ @DIRS@ @OUT@`; exit 0 clean, 1 new findings, 2 tool/input error). A finding reported on an unchanged line is missed: the whole-repo run belongs to the nightly job |
| `selftest/<test_id>/{base,head}/` | one case per change-scoped test; `tests/test_selftest.py` builds a two-commit repo and runs the real tool through `run_test.py`. Language SAST tests: the planted line is reported and the old vulnerable line is not. Container and IaC tests (hadolint, image scan, Checkov, Trivy config, kube-linter): the planted rule (`DL3002`, `github-pat`, `CKV_K8S_16`, `KSV-0017`, `privileged-container`) is reported on the head commit and not on the base. The ZAP tests have no self-test yet (they need the 3.8 GB ZAP image and a running app); the demo patch 05 run is the end-to-end check. Skipped when a tool is not installed; Semgrep packs, Trivy databases and the image case's base image need `CHANGE_INTEL_SELFTEST_NET=1`, the image case a running Docker daemon |
| `decide.py`, `client_gate.py`, `client_comment.py`, `client_catalogue.py`, `client_results.py` + `client-catalogue.example.toml`, `github/client-pipeline-example.yml` | the agent as a decision maker over the **client's own** security jobs (below); advisory mode |
| `catalogue_doc.py` | regenerates the table in `policy/README.md` |
| `fixtures/` | sample assessments: `none`, `low`, `medium`, `high`, `invalid_model_fallback`, `hostile_text`, and `bad/` ones the guard must reject |
| `tests/` | pytest for all of the above, plus actionlint and zizmor on the workflows. In this repo they run on Ubuntu and Windows via `.github/workflows/change-intel-ci.yml` |

All scripts are standard-library Python 3.11+ and run on Linux and Windows; only the workflow
itself assumes an ubuntu runner.

## Set up a repository

1. Copy `github/change-intel.yml` to `.github/workflows/change-intel.yml` and
   `github/example-caller.yml` to `.github/workflows/security.yml`. Edit the caller's inputs:
   `engine-repository`/`engine-ref` (where the engine comes from; empty = this repo, base branch
   as it is now), and `app-start`/`app-url` if ZAP and the two-user harness should run.
2. Settings → Environments → **`security-review`** → required reviewers (the AppSec team). GitHub offers
   required reviewers on public repositories, and on private ones only with GitHub Enterprise. Without them
   the `human-review` job fails (it checks the run's approval record), so a change that needs review cannot
   pass the gate.
3. Settings → Branches → protect `main` → required status check **`change-intel / change-intel gate`**.
4. Optional secrets: `ANTHROPIC_API_KEY` (Claude model; without it the engine runs rules-only),
   `ENGINE_TOKEN` (read-only token if the engine repo is private).
5. For the two-user tests add `.change-intel/authz.toml` (users, login, objects, checks); see
   `demo/app/.change-intel/authz.toml`.

The caller grants `contents: read`, `pull-requests: write` (the comment) and `actions: read` (the approval
check); the workflow cannot use more than the caller grants.

`demo/setup_demo_repo.py` does steps 1 and 5 for the demo app.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `engine-repository` | `""` | repo holding `change-intel/`; empty = this repo, base branch as it is now |
| `engine-ref` | `""` | ref of that repo; empty = PR base (same repo) or default branch |
| `engine-path` | `change-intel` | folder of the engine inside the repo |
| `model` | `none` | model when no Anthropic key is available (`none` = deterministic rules only) |
| `anthropic-model` | `claude-sonnet-5-5` | used when the `anthropic-api-key` secret is set |
| `app-start`, `app-url` | `""` | start the app inside the test job for ZAP / authz tests |
| `fail-on-findings` | `true` | scanner findings fail the gate (set `false` for intentionally vulnerable apps such as Juice Shop) |
| `allow-skipped` | `false` | let app tests pass as `skipped` when no app is configured |
| `review-environment` | `security-review` | environment whose reviewers approve risky changes |
| `post-comment` | `true` | post/update the PR comment |
| `merge-check` | `true` | run the merge logic-bug check |
| `merge-check-open-prs` | `5` | other open PRs into the same branch to check against (0 = base branch only) |
| `merge-test-command` | `""` | optional test command run on the merge of the base branch and the PR |
| `dependency-check` | `true` | run the dependency reachability check |
| `openrouter-model` | `google/gemma-4-31b-it+qwen/qwen3.8-27b` | used for the assessment when only the `openrouter-api-key` secret is set; two models joined by `+` assess together and their verdicts merge, adds-only (plan step 9); one model also works (`z-ai/glm-4.7` before 22 Nov). The nightly depfix workflow uses one model, `google/gemma-4-31b-it` |

Model choice (`run_assess.py`): with the `anthropic-api-key` secret → `anthropic-model`; else with
the `openrouter-api-key` secret → `openrouter:<openrouter-model>`; else → `model` (default `none`). The
merge and dependency jobs always run rules only (no key reaches them). Fork PRs never receive secrets, so they always run rules-only.

## The client's own security jobs (decision maker, advisory mode)

Direction proposed in [docs/decision-maker-integration.md](../../docs/decision-maker-integration.md) (PR #50): the agent
decides which of the client's own security jobs run on a PR and judges their results; it ships no scanners. The
engine runs from the image of [docs/engine-image.md](../../docs/engine-image.md).

| Piece | What |
|---|---|
| `.change-intel/catalogue.toml` (example: `client-catalogue.example.toml`) | the client's jobs: workflow job id, result file and format (`sarif`, `junit`, `exit`), and for selection `categories` / `min_risk` / `triggers`. `settings.baseline` is the client's minimum; `settings.findings = "new"` makes the gate count only the findings a PR introduced (SARIF jobs; per job too). Validate with `python ci/client_catalogue.py --catalogue ...`. Read from the **base branch**, never from the PR |
| `decide.py` | assessment + catalogue -> `run` (JSON list of ids), `review`, `risk`. The baseline and the jobs the selection rule picks run (accuracy-plan step 14.4); `settings.selection = "advisory"` runs every job |
| `shadow.py` | what each chosen job could find (accuracy-plan steps 22.4, 22.5): for each optional job whose profile has a tool contract (`policy/contracts/`, today `bandit`), whether this change could make it report something new. Writes `shadow.json` next to the assessment; `decide.py` copies it to `decision.json`, the PR comment shows it next to what the job found (a finding of a would-skip job is a **miss**), `decide` (with `selection = "enforce"` and `findings = "new"`) chooses such a job only when the change could make it report something new, and the gate checks that answer against decide's fingerprint; baseline jobs always run. `settings.contracts = "show"` in the client's catalogue turns this off (information only): use it when the tool runs custom rules or plugins, which the contract does not know. Unreadable, failed or slower than 30 s: "would run" |
| `advisory_report.py` | evidence for plan step 14.4 from a client's real pull requests: reads past advisory runs (decide's `would_run`, each job's result and duration; GitHub API through `gh`, read only) and reports, per job, how often the selection rule would have skipped it, the job-minutes that saves, and every time a job it would have skipped found something (a miss). Counts like the gate (new findings only when the catalogue says so). Reports; decides nothing. Runs on a laptop, not in the image |
| `tool_profiles.py` + `policy/tool_profiles.toml` | the tool knowledge base (accuracy-plan step 14.1): 27 well-known tools with result format, categories, `min_risk`, triggers and the tests of `policy/tests.toml` each stands in for, every mapping with a reason from the tool's docs. A client catalogue job takes them as defaults with `profile = "<id>"`. Validate with `python ci/tool_profiles.py` |
| `gitlab/client-pipeline-example.yml`, `gitlab_client.py` | GitLab CI adapter: `change-intel-decide` (stage `.pre`), the optional `change-intel-deps` and `change-intel-gate` (stage `.post`, `when: always`) in the engine image; the client's jobs get `allow_failure: true` and their result file as an artifact. `gitlab_client.py gate` reads the pipeline through the API (token `CHANGE_INTEL_GITLAB_TOKEN`: Reporter, `read_api`; `api` for `--note`): job states, each result file from its own job's artifacts (so no fingerprints are needed), decide's assessment and diff, and the merge request's approvals (someone other than the author, or one of `CHANGE_INTEL_REVIEWERS`) as the review; then runs `client_gate.py` unchanged and, with `--note`, writes one merge request note, updated in place. Ships in the image from v0.2.5. Job choice (from v0.3.5): the client's jobs sit in `.gitlab/security-jobs.yml` (`gitlab/security-jobs-example.yml`), `gitlab_client.py child` writes a child pipeline that turns off the jobs decide did not choose, and the gate (`--jobs-trigger`) reads that child pipeline. An approval before the last push does not count. Run on a real self-hosted GitLab 19.7 on 28 Dec 2026 (rules only), not on GitLab.com; no merge check yet (it lists other open PRs through GitHub) |
| `client_gate.py` | the one required check. Re-derives the decision; a chosen job that was skipped, cancelled, not wired into `needs`, left no readable result file, or reported findings (when `fail_on_findings`; with `findings = "new"` only those on the PR's changed lines / files, from `--diff`) fails; so does a failed `decide` or a missing approval when review is required. Results only from `change-intel-result-<id>/<file>`. Fingerprints: a job that runs the PR's code could replace another job's artifact (with the run's artifact token), not its outputs, so a file is trusted only when it matches its job's SHA-256 output (`decide`'s `handover`, each result job's `result-sha256`); `--require-fingerprints` fails on a missing one |
| `client_nightly.py` + `github/client-nightly-example.yml` | the client pipeline's nightly full scan: every catalogue job on the whole default branch, every finding counts (old ones too), no `decide`. Fail closed like the gate (job not passed, no readable result, result not the file the job wrote). The safety net that makes plan step 14.4 (skipping jobs on pull requests) safe; until then it shows the old findings that `findings = "new"` leaves out. Needs engine v0.2.5 or later |
| `github/client-pipeline-example.yml` | GitHub adapter: the `decide`, `human-review` (approval by someone other than the PR author) and `gate` jobs, and the `needs` / `if` / upload lines each security job gets |
| `client_comment.py` | the client pipeline's one PR comment, updated in place (jobs `change-intel-comment` after decide and the two checks, `change-intel-comment-final` after the gate): risk, why, review, the jobs and what the selection rule would run, the merge and dependency checks, then the gate's table and result. Decides nothing; shows only files the gate would trust (`client_gate.check_handover`, `file_untrusted`); everything from the change, the model or a report is escaped. Same-repo PRs only (fork PRs have a read-only token). Needs engine v0.2.5 or later; with an older image the job passes and posts nothing |
| `client_init.py` | onboarding (`change-intel init`): reads the client's `.github/workflows/`, finds the jobs that run a knowledge-base tool (by their `uses:` actions, `run:` commands and images, never names or conditions), drafts `.change-intel/catalogue.toml` (`profile`, `findings = "new"`, the SARIF file the job already writes, a suggested baseline) and wires that workflow: `needs: decide` and the run condition on each tool job, the upload step for SARIF jobs, the `decide` / `human-review` / `gate` jobs with the pinned image. Dry run by default; `--write` writes both (never overwrites a catalogue). It never touches a scan step; a job's own `if:`, a matrix job, a reusable-workflow job or a job with no named SARIF file are reported (job result only) for the client to finish. One workflow: tool jobs in other workflows are listed, since `needs` works within one workflow |
| `client_doctor.py` | the setup checker (`change-intel doctor`): reads a client repository's settings through the GitHub API (read only) and reports, with how to fix each: the gate is a required check, nobody (admins included) can bypass it, the `security-review` environment has reviewers (warns on one: their own PRs can never be approved), the catalogue is on the default branch and validates, the workflow runs on `pull_request` with the image pinned by digest and `fetch-depth: 0`, CODEOWNERS covers `.change-intel/` and the workflows, the model key exists, and (`--pack`) the offline pack's age, shown not enforced. Works with a read-only token (the branch endpoint shows whether the checks bind admins); an admin token reads more. Exit 1 when a check fails |

Every security job `needs: decide`, so decide's artifact exists before any job that runs the PR's code starts; a job
that uploads another job's `change-intel-result-<id>` first makes that job's own upload fail, and the gate then fails;
one that deletes and re-uploads it afterwards is caught by the fingerprint.
Other platforms (Azure DevOps, Jenkins) are not written yet.

### A review is not lost by running again (accuracy-plan step 23.3)

Every run assesses the change again, and the models do not always give the same risk, so "re-run the jobs" or one more
push could make a required review go away (on our practice set: 5 of the 84 cases labelled `high` or more need review in
some runs only). In the example workflow:

- the `review-marker` job (`change-intel review required`) has `human-review`'s condition and no environment; it records
  in seconds that the run required review, and keeps its `success` when a new push cancels the run;
- the `decide` step "Earlier runs of this pull request" (`ci/earlier_review.py`, `actions: read`) asks GitHub for the
  earlier runs of the same workflow on the same head branch, and this run's earlier attempts; a finished marker job
  there adds the review reason "an earlier run of this pull request required review";
- `decide` fingerprints `earlier.json` with its hand-over, and the gate and the PR comment read it only against that
  fingerprint (a listed file that is missing or different requires review).

It only adds a review: no risk, job or finding changes. No answer from GitHub requires review (fail safe). Once a pull
request has required review, every later run of it needs the reviewer, also after the risky lines are gone: the reviewer
sees that in the diff. To switch it off, delete the step (and the marker job). Limits: a new pull request from a new
branch starts fresh; GitHub only; needs an engine image with `ci/earlier_review.py` (releases after v0.3.5; with an older
image the step says so and changes nothing). **Not yet run on GitHub.**

## Nightly dependency fixes

Copy `github/change-intel-depfix.yml` to `.github/workflows/` and `github/example-depfix-caller.yml` to
`.github/workflows/security-depfix.yml`; set `install-command` and `test-command` (`{worktree}` is the throw-away
checkout depfix tests in). Optional secrets: `OPENROUTER_API_KEY` or `ANTHROPIC_API_KEY` (code repairs after an
upgrade, and mitigations), `CHANGE_INTEL_PR_TOKEN` (pull requests opened with the default `GITHUB_TOKEN` do not
start other workflows, so the PR checks would not run on them).

Every night: `reach --all` on the default branch → for each dependency with an advisory that the code reaches
(`reachable` first, then `unknown`; at most `max-packages`): `change-intel depfix`; when no upgrade verifies and the
package is `reachable`, `change-intel mitigate`. Each result becomes a **draft** pull request
(`change-intel/depfix/<pkg>-<version>` or `change-intel/mitigate/<pkg>`; skipped when that branch already exists)
that then goes through the normal PR checks and review. Nothing is merged.

## Nightly full scan

Each pull request runs only the tests its change needs. Copy `github/change-intel-nightly.yml` to `.github/workflows/`
and `github/example-nightly-caller.yml` to `.github/workflows/security-nightly.yml` to also run **every catalogue test
once a night on the whole default branch**, so whatever the per-change selection skipped is checked within a day.

- `matrix.py --all`: every catalogue test except those marked `nightly = false` (a question that only exists for a
  change: `sca_new_packages` vets the packages a PR adds; the nightly Trivy / OSV-Scanner runs cover every dependency).
- `full_scan_base.py`: the tests take `--base` / `--head`; for a full scan it makes, in the checkout only, an empty
  commit and a commit with today's tree whose parents are that empty commit and the real HEAD. Every file then counts as
  changed, Semgrep reports every finding, and gitleaks reads the whole history.
- `nightly_summary.py`: one table of every test's result; the run fails on findings, errors or a missing result (fail
  closed), so a red nightly means "someone look". App tests without `app-start` / `app-url` are listed as skipped.
- Trial on this repository (`.github/workflows/nightly-full-scan-trial.yml`, 21 Nov): 27 tests in 3.5 minutes (slowest
  Checkov, 2.8 min); 22 found the planted problems in our fixtures, the 5 app tests skipped, no error, no missing result.

## Security design

* **No `pull_request_target`.** Fork PRs get a read-only token and no secrets. The comment job
  is skipped for them; the assessment is still in the job summary and the artifact.
* **Trusted engine.** The engine, the catalogue and these scripts are checked out from the base
  branch as it is now (or a pinned engine repo/ref), never from the PR head, so a PR cannot weaken the
  policy that judges it. The PR code is checked out separately into `target/` and only read
  (or, for app tests, run in a job with no secrets).
* **The base branch as it is now.** The plan job takes it from GitHub's test merge commit for the PR
  (first parent; the second must be the PR head) and the diff base from the merge base, not from the
  event's `base.sha`: GitHub sets that when the PR is opened and does not move it with the branch.
  Found on the demo repository: with `base.sha` the merge check compared a PR with a `main` that was
  three commits old, and the engine came from that old commit too.
* **Least privilege.** `permissions: {}` at the top; `contents: read` per job; only `comment` has
  `pull-requests: write`, and it never checks out code. `persist-credentials: false` everywhere.
* **An approval is checked, not assumed.** An environment without required reviewers lets the
  `human-review` job start by itself, so the job reads the run's approval record (`actions: read`) and
  fails unless a reviewer approved this run in `review-environment`. Found on the demo repository: on a
  private repository without that rule the job had passed on its own.
* **Pinned supply chain.** Actions pinned to full commit SHAs; scanners from `tools.lock.toml`
  (exact versions, SHA-256 verified, ZAP image by digest). No third-party "setup-scanner" actions.
* **No script injection.** No `${{ }}` inside `run:`; values come through `env:`. Test commands
  come only from the catalogue; the matrix carries ids, and `run_test.py` refuses unknown ids.
* **Fail closed.** Engine crash/timeout/invalid output → fallback assessment with
  `human_review: true` and **every catalogue test** (the engine could not choose, so none is left out); any
  `error`/missing result fails the gate; a result.json counts only from its own test's artifact
  (`change-intel-test-<id>/<id>/result.json` with the same id inside), so a test job that runs the PR's code cannot
  forge another test's result; a model
  that lowers the risk below the deterministic floor is overruled and triggers review.
* **Untrusted text stays inert.** The PR title/body is passed to the engine as a file (data);
  model text in the comment is escaped (`tests/test_render_comment.py` has the hostile cases).
* **Project code never sees a key or token.** depfix / mitigate / merge-check run the project's own commands with
  every variable that looks like a key, token or password removed (`proc.project_env`). The nightly depfix job also
  runs them as a separate user without sudo (`CHANGE_INTEL_PROJECT_USER=change-intel-project`, created by the
  workflow): the runner user has passwordless sudo and can read any process's `/proc/<pid>/environ`, so a package's
  install script running as that user could otherwise read the model key from the engine process.
* **The writing job runs no project code.** In the nightly workflow only `propose` can push; it checks each patch
  again (no CI files, no existing test changed, no deletion, size limit), applies it with git hooks disabled,
  pushes, and opens a draft PR. The `fix` jobs that run install / tests have a read-only token.
* **Merge check token.** The `merge-check` job's token (contents + pull-requests: read) is used in one step to list
  and fetch the other open PRs (passed per git call, never written to `.git/config`); the step that runs the check
  (and the optional test command on PR code) has none.
* **Known limit.** A same-repo PR can edit `.github/workflows/*` itself. Protect the workflow
  files and `change-intel/policy/` with CODEOWNERS, or call the reusable workflow from a separate
  repo pinned by SHA.

## Run the tests

```bash
cd change-intel
uv run --no-project --with pytest --with pyyaml python -m pytest ci/tests demo/tests
```

Optional tools make more tests run (otherwise they are skipped):

```bash
python ci/install_tools.py --dest ~/.local/bin actionlint
uv tool install zizmor==1.32.0
uv tool install semgrep==1.183.0
python ci/install_tools.py --dest ~/.local/bin bandit   # bandit[sarif], pinned
python ci/install_tools.py --dest ~/.local/bin hadolint trivy kube-linter checkov   # container + IaC self-tests (Linux)
CHANGE_INTEL_SELFTEST_NET=1 uv run --no-project --with pytest --with pyyaml python -m pytest ci/tests/test_selftest.py
```
(On Windows set `PYTHONUTF8=1` when running Semgrep by hand: it writes SARIF with the console encoding.)

Once the engine's `pyproject.toml` is on `main`, `uv run pytest ci/tests demo/tests` works too.

## Try the scripts by hand

```bash
python ci/matrix.py --assessment ci/fixtures/high.json
python ci/render_comment.py --assessment ci/fixtures/high.json
python ci/guard_check.py --assessment ci/fixtures/bad/missing_baseline.json
python ci/run_test.py secrets_gitleaks --target ../ --base HEAD~3 --head HEAD
```
