# Plan step 14.3: advisory replay on real history

A measurement only (docs/accuracy-plan.md, step 14.3): `decide` in advisory mode on the last 50 merged pull requests of
3 public projects that run their own security jobs in CI. It reports which jobs the selection rule (`ci/decide.py`
`choose`) would have skipped and whether any skipped job found something on that PR. Nothing is tuned on it; a miss
becomes new dev cases from other projects first.

Everything below was fixed on 3 Dec 2026, in this folder's first commit, before any assessment ran.

## Projects (rule)

Public GitHub projects that are in no benchmark split or live-suite list, whose pull requests run at least 3 security
jobs that match step 14.1 profiles, with at least 2 different tools. Surveyed 3 Dec (one recent merged PR each):
sigstore/cosign, ossf/scorecard, google/osv-scanner, anchore/syft, anchore/grype, sigstore/sigstore-python,
pypi/warehouse, PyCQA/bandit, pypa/pip-audit, trailofbits/rfc8785.py, python-poetry/poetry, mastodon/mastodon,
backstage/backstage (sigstore-js, fastapi, gitea: already used). Those meeting the rule: pypi/warehouse (CodeQL
python / javascript / actions, zizmor), google/osv-scanner (CodeQL go, OSV-Scanner, zizmor), anchore/syft and
anchore/grype (CodeQL go / javascript / python / actions, zizmor), ossf/scorecard (CodeQL go / javascript,
dependency review). Picked: one per main language first (Python: **pypi/warehouse**; Go: **google/osv-scanner**, the
most distinct tools), then the most security jobs: **anchore/syft** (grype is its sibling with the same workflows).

## Client catalogues

`<project>.toml`, one per project, in the client catalogue format, built only from 14.1 profiles. Each CodeQL
language job is its own catalogue job (`profile = "codeql"`) whose `triggers` name only its language, as a client
would write it; everything else comes from the profile. Baseline: the CodeQL job of the project's main language (what
GitHub's default setup runs on every pull request).

## Pull requests

The 50 most recently merged pull requests into the default branch as of the collection run (3 Dec 2026), bots
included (dependency updates are part of the history). Each is assessed on merge-base..head of the PR, rules only and
with the default pair (`openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b`), with `--no-semgrep` (the
default engine image has no Semgrep, so this is what a client's `decide` sees). PR title and body are not passed.

## "Found something" (read from the PR head commit's public check runs)

- CodeQL jobs: GitHub's `CodeQL` results check (app github-advanced-security) reports new alerts in code the PR
  changed; each alert annotation is given to the language job by its file (`.py`/`.pyi` python, `.js`/`.ts`/`.jsx`/
  `.tsx`/`.mjs`/`.cjs` javascript, `.github/workflows/*` and `action.yml` actions, `.go` go); an alert that cannot be
  placed counts for every CodeQL job.
- zizmor: the `zizmor` results check reports new alerts, or the project's own zizmor job failed.
- OSV-Scanner: the `osv-scanner` results check reports new alerts, or the project's `osv-scan` job failed.
- No result for a job on that PR (the project's own path filters skipped it): reported as "not run by the project"; it
  cannot show a miss either way.

## Output

`benchmark/results/20261203-step14.3_*.json` and the report: per project and model, jobs chosen and skipped per PR,
every skipped job that found something with the PR, the alert and the assessment's reasons.
