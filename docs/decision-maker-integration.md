# Client integration: the agent as a decision maker (option A)

**Status: proposed, 1 Dec 2026, for the team to agree.** Management gave the agent's idea a green light after the
24 Nov demo (refinements to follow later) but did not like how it plugs into a pipeline today. This document is the
direction we arrived at; nothing here is built yet. Building it is packaging / integration work
(`Plan step: none (packaging / CI)`) except where noted in section 9.

## 1. The problem with today's integration

To use the agent today a repository needs:

- a copy of the 672-line `ci/github/change-intel.yml` plus a caller (and two more files for the nightly jobs);
- the engine itself: vendored into the repo, checked out from ours, or (PR #49) pulled as an image;
- our own copy of every scanner (Semgrep, Trivy, Gitleaks, Checkov, ZAP ...), installed per run or in the 1.3 GB
  `full` image;
- 9 jobs and 15+ checks on every pull request;
- GitHub Actions: nothing else is supported.

Clients already have security tools (Fortify, Checkmarx, Snyk, SonarQube, ZAP ...), licensed and wired into their own
pipelines. They do not want ours next to them.

## 2. The decision

**The agent decides which of the client's own security jobs run on a pull request. It does not run the scanners.**

- Our container image holds the engine only (about 175 MB to download since v0.2.7: rules, the AI pair, the guard,
  merge check, dependency reachability, gate, and Semgrep for the engine's own AST rules). No scanner is shipped for the
  client's pipeline.
- At onboarding we build a **client catalogue**: each of the client's tools, its description, the categories it covers
  and the job that runs it. Well-known tools come from our **tool knowledge base**, so most entries are a few lines.
- The **client sets the minimum baseline**: the jobs that always run whatever the agent says.
- The client's pipeline runs the chosen jobs with its own tools, runners and licences. Our gate reads their results.

One-line pitch: *we don't replace your security tools; we decide when each one runs and read what it found.*

## 3. Architecture

### 3.1 Onboarding (once per client)

```
our tool knowledge base ─┐
                         ├─► onboarding mapping ─► client catalogue ─► validate on the client's past PRs
client's existing jobs ──┘   (tool -> categories,   (baseline set by
                              job, result file)      the client)
```

### 3.2 Every pull request

```
pull request opened
   │
   ▼
decide   (our image)  reads the diff + client catalogue: rules, AI pair, guard  ->  which jobs to run,
   │                  whether a human review is needed; posts the PR comment
   ▼
client's pipeline     runs the baseline jobs always, and the optional jobs the decision chose; the rest are skipped
   │
   ▼
review   (platform)   only when required: the platform's own approval (e.g. a GitHub environment)
   │
   ▼
gate     (our image)  re-derives the decision, checks every chosen job's result, the baseline and the approval
   │
   ▼
merge / review / block   (gate is the one required check)
```

| Step | Who runs it | Why |
|---|---|---|
| decide | our image | the decision is our product: same tested rules for every client |
| scans | client | their tools, licences, runners; nothing of theirs is replaced |
| review | the CI platform | identity, the approve button and the audit trail belong to the platform |
| gate | our image | enforcement must be the same tested logic everywhere; it also verifies the approval (who approved, not the PR author) |

## 4. The client catalogue

Same model as `policy/tests.toml` today (baseline, categories, triggers, `min_risk`), plus where the job lives and
where its result is. Draft format:

```toml
# .change-intel/catalogue.toml
[settings]
baseline         = ["gitleaks", "semgrep"]   # the client's choice: always run; the AI can never remove them
fail_on_findings = true
review_risk      = "high"                    # at or above: the review step is required

[tests.fortify]
profile   = "fortify-sast"                   # defaults from the tool knowledge base
job       = "fortify"                        # the client's job / template / stage
results   = "fortify.fpr"                    # what the gate reads
min_risk  = "medium"
languages = ["java", "csharp", "python"]

[tests.snyk]
profile  = "snyk-open-source"
job      = "snyk"
triggers = ["deps.changed"]                  # rule-based: always when a manifest changes
results  = "snyk.sarif"
```

The hard rules stay as they are today: the baseline always runs; the AI picks only ids that exist in the catalogue;
the gate fails if a baseline job is missing.

## 5. How the client's pipeline runs only the chosen jobs

Every optional job gets one condition that reads the decision; baseline jobs get none; jobs not chosen are skipped
(no runner, no scan). The condition must be a **runtime** one, because the decision exists only after `decide` ran.

| Platform | Mechanism |
|---|---|
| GitHub Actions | `needs: decide` + `if: contains(fromJSON(needs.decide.outputs.run), 'fortify')` |
| Azure DevOps | `condition: eq(dependencies.decide.outputs['ci.RUN_FORTIFY'], 'true')` (not `${{ parameters }}`: those are fixed when the run starts) |
| GitLab | `rules:` are fixed when the pipeline is created, so `decide` writes a child pipeline YAML with only the chosen jobs and a `trigger:` job runs it |
| Jenkins | `when { expression { 'fortify' in decision.run } }` per stage |

Fail safe: if `decide` fails, optional jobs run anyway (for example on GitHub
`if: always() && (needs.decide.result != 'success' || contains(...))`), and the gate fails because `decide` did not
succeed.

### 5.1 What a GitHub client adds (example)

For a typical pipeline with 6 scan jobs (Gitleaks, Semgrep, Fortify, Snyk, Trivy image, ZAP):

| What | Change |
|---|---|
| `.github/workflows/security.yml` | + `decide` job, + `review` job, + `gate` job (about 35 lines); + 2 lines (`needs`, `if`) per optional job; + 4 lines per job to hand its result to the gate (not needed where the gate can read GitHub code scanning) |
| `.change-intel/catalogue.toml` | new, about 40 lines, written at onboarding |
| Settings | secret `CHANGE_INTEL_MODEL_KEY` (none for rules only or the client's own model endpoint); environment `security-review` with required reviewers; branch protection requires only `gate`, for administrators too |

No scanner step changes.

## 6. Gate rules

The gate runs last and always (`if: always()`), receives every job's state (`toJSON(needs)` on GitHub) and works the
decision out again from the catalogue and the assessment: it never trusts job outputs alone. Today's `ci/gate.py`
already does this for our own catalogue.

| Job was ... | Its result | Gate |
|---|---|---|
| not chosen | skipped | pass (not checked) |
| chosen | ran, no findings | pass |
| chosen | ran, findings | fail if `fail_on_findings`; with `findings = "new"` only findings the PR introduced count |
| chosen | skipped, failed, cancelled | fail |
| chosen | ran but left no result file | fail ("no result" never means "nothing found") |
| baseline | anything but ran-and-passed | fail |
| `decide` itself | not success | fail |
| any job with a result file | file differs from the SHA-256 the job output (`result-sha256`), or none given | fail |
| `decide`'s assessment / diff | differs from its `handover` output | fail (a diff it did not list is ignored) |
| review required | not approved, or approved by the PR author | fail |
| change-intel's merge / dependency check (`--check`) | job not success, report missing or not the file it wrote | fail |
| change-intel's merge / dependency check (`--check`) | report asks for review | review required (row above) |

Results are read as SARIF by default (most tools export it), JUnit or exit code as a fallback, and a per-tool adapter
only where needed (for example Fortify `.fpr`).

**change-intel's own checks (optional, `Plan step: none (packaging)`).** Next to the client's jobs the example runs
two jobs of ours from the engine image, rules only, on every pull request: `change-intel-merge` (`ci/run_merge.py`:
logic bugs that appear only when this PR is merged with the base branch as it is now or with another open PR into the
same branch; needs `pull-requests: read`) and `change-intel-deps` (`ci/run_deps.py`: dependencies with known
advisories that the code reaches; reads OSV, GitHub and the package registries). Their review rules are the ones of
our own pipeline, unchanged. Each outputs `review` (to the `human-review` condition) and the SHA-256 of its report
(`result-sha256`); the gate reads the report with `--check JOB=PATH`. Choosing when they run is selection (plan step
14): until then they always run. A client leaves one out by deleting its job, its `needs` entries and its `--check`.
Without internet, the dependency job reads the client's mirrors and an offline advisory pack from repository variables
(or secrets, for an address that carries a token): `CHANGE_INTEL_OSV_URL`, `CHANGE_INTEL_PYPI_URL`,
`CHANGE_INTEL_NPM_REGISTRY`, `CHANGE_INTEL_GITHUB_URL`, `CHANGE_INTEL_ADVISORY_PACK` (docs/m3-merge-check-and-depfix.md
section 3).

**New findings only (`settings.findings = "new"`, or per job).** A client's default branch usually has findings
already; counting them would fail every pull request. With `"new"` the gate counts a SARIF finding only when one of its
locations (its location, a related location or a step of its code flow) is in a file the PR changed, on a changed line
or with no line. `decide` writes the diff of the merge commit the jobs scan (`git diff -U0 github.sha^1 github.sha`)
next to the assessment; without it every finding counts. Anything that cannot be placed counts (no file, a file-level
dependency finding in a changed manifest, a changed binary file). What it gives up: a finding the PR causes on a line
it did not touch, with no related location on a changed line, is treated as old. Old findings belong to a full scan of
the default branch (nightly or on push), not to the PR. JUnit and exit-code jobs always count everything.

## 7. Security notes

- On `pull_request` GitHub runs the **PR's own copy** of the workflow, so a PR could edit the gate or the conditions
  away. Mitigations, set at onboarding: org-level required workflows through rulesets (strongest: the workflow lives in
  a central repo; needs an Enterprise plan), CODEOWNERS on `.github/workflows/` and `.change-intel/`, and requiring
  only the `gate` check (a deleted gate never reports, so the PR stays blocked).
- The gate holds only if the branch rule binds administrators too. By default GitHub lets an admin merge past a
  required check: in branch protection tick "Do not allow bypassing the above settings", in a ruleset leave the
  bypass list empty. The client demo showed the gap on 3 Dec: its owner merged the authorization-removal PR while
  its gate still waited for a reviewer (reverted the same day). Add the second reviewer first: once administrators
  are bound, a PR that needs review waits for someone other than its author.
- Artifacts are not a trust boundary inside a run: a job that runs the PR's code (the app's tests, a build) can read
  the run's artifact token from the runner (the runner user has sudo) and delete and re-upload any artifact of the
  run: a forged assessment (risk none, no review), an empty diff (every finding old), a clean SARIF. It cannot change
  another job's outputs. So `decide` outputs the SHA-256 of what it hands over (`handover`) and every job with a
  result file outputs that file's SHA-256 (`result-sha256`); the gate, with `--require-fingerprints`, trusts a
  downloaded file only when it matches (3 Dec, `ci/client_gate.py`). A job that runs the PR's code before its own
  scan can still tamper with its own result: keep scans and the PR's code in separate jobs.
- The image is pinned by digest and signed (cosign, SBOM: PR #49).
- Client code and scans stay on the client's infrastructure; only the diff goes to the model, or nothing (rules only,
  or the client's own model endpoint).
- Optional nightly full run of every catalogue job as the safety net when the client makes expensive scans
  conditional.

## 8. Rollout per client

1. **Advisory mode first (optional)**: `selection = "advisory"` in the catalogue. `decide` comments which jobs it would run
   and skip; every scan keeps running. Enforcement (`selection = "enforce"`, the default since v0.3.1, plan step 14.4)
   is a one-line change after it.
   A few weeks of this on real PRs is the client's trust period and our accuracy check on their code (we have no sealed
   test set left).
2. **`change-intel init`**: reads the client's workflow files, drafts the catalogue from the knowledge base and opens one
   pull request with the `decide` / `gate` jobs and the conditions. The client reviews a PR instead of writing YAML.
   **Built (3 Dec, GitHub):** `ci/client_init.py --repo PATH [--write]` drafts the catalogue and wires one workflow
   (ci/README.md); opening the pull request is left to the client's own `git` / `gh`. Tried on the workflows of
   pypi/warehouse, google/osv-scanner and anchore/syft: every patched workflow is valid YAML with every tool job wired.
   Limits: jobs in other workflows are listed, not moved; matrix, reusable-workflow and no-SARIF jobs count by job
   result only; a job's own `if:` is left for the client to merge.
3. **Enforcement**: merge the conditions, make `gate` the required check.
4. Enterprise clients: one central org workflow and catalogue (rulesets), zero edits per repository.

## 9. What exists and what is new

| Already built (reused) | New |
|---|---|
| engine: facts, rules, AI pair, guard (`facts.py`, `ensemble.py`, `guard.py`) | tool knowledge base (profiles for well-known tools) |
| catalogue format and baseline rule (`policy/tests.toml`, `guard_check.py`) | client catalogue: loader, layering on our defaults, `job` / `results` fields, validation |
| gate logic (`ci/gate.py`), PR comment (`ci/render_comment.py`) | `change-intel decide` and `change-intel gate` commands; result adapters (SARIF, JUnit, `.fpr`) |
| merge check, dependency reachability | CI output adapters (GitHub, Azure DevOps, GitLab child pipeline, Jenkins) |
| engine image, signed, pinned (PR #49, open) | comment and approval checks for GitLab / Azure Repos / Bitbucket; `change-intel init` (GitHub built 3 Dec); replay of past PRs |

**Plan step needed:** the client catalogue, the knowledge base and test selection over client tools change the
catalogue and how tests are chosen, so they need an agreed step in [accuracy-plan.md](accuracy-plan.md) first
(CLAUDE.md section 1). The commands, adapters and image are packaging.

## 10. Open questions for the team

1. Agree on this direction (and that we stop shipping scanners in the image for client pipelines).
2. The first client's CI platform: it decides the first adapter (Azure DevOps is likely for an enterprise with Fortify).
3. Human review outside GitHub environments: which native approval per platform, and how the gate checks it.
4. Apps that must run for DAST (ZAP, two-user test): the client's job starts them, or a preview URL.
5. Merge PR #49 (engine image) as the base for this.

**Not now:** a GitHub App (GitHub calls a hosted service of ours on every PR, no YAML in the client repo). It needs a
service that we or the client run 24/7; revisit as a product decision later.
