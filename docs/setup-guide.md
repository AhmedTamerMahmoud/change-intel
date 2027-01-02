# Setup guide

Three ways to use the engine:

| Way | For | Time |
|---|---|---|
| [1. On your machine](#1-on-your-machine) | trying it on a change, running the benchmark | about 10 minutes |
| [2. In a client's own pipeline](#2-in-a-clients-own-pipeline-recommended) **(recommended)** | a repository that already has its own security jobs: change-intel decides which run and judges their results, and ships no scanners | about 30 minutes |
| [3. Our full pipeline](#3-our-full-pipeline) | a repository with no security jobs of its own: our pipeline brings the scans too | about 20 minutes |

Updated 2 Jan 2027 for engine image v1.0.0. Background: [decision-maker-integration.md](decision-maker-integration.md).

## 1. On your machine

Needs Python 3.12, git and [uv](https://docs.astral.sh/uv/). Optional: Semgrep (`uv tool install semgrep`) for the Semgrep
rules.

```bash
git clone https://github.com/AhmedTamerMahmoud/change-intel.git
cd change-intel/change-intel
uv sync
```

**Rules only** (free, no key, about 0.1 s per change):

```bash
uv run change-intel assess --diff benchmark/cases/planted-express-cors-reflect/change.patch --text
```

**With the AI.** Get an [OpenRouter](https://openrouter.ai) key with loaded credit and put it in `change-intel/.env`
(git-ignored; never commit it):

```
OPENROUTER_API_KEY=...
```

```bash
uv run change-intel check --model openrouter:google/gemma-4-31b-it
uv run change-intel assess --diff benchmark/cases/planted-express-cors-reflect/change.patch --text \
  --model "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b"
```

A change in a local git repository:

```bash
uv run change-intel assess --repo ../my-repo --base main --head my-branch \
  --model "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b" \
  --out assessment.json --summary summary.md
```

`assessment.json` holds the risk, the security areas with file:line evidence, the tests to run and whether a person must
review. Other commands: `change-intel merge-check` (two branches), `change-intel reach --repo . --all` (which vulnerable
dependencies the code reaches), `change-intel depfix` / `mitigate` (verified upgrade or call-site patch on a new branch),
`change-intel advisory-pack build / verify` (the offline advisory pack).

**Models:** `none` (rules only), any `openrouter:<vendor/model>`, two or three joined by `+` (all assess, answers merge, adds
only), a local [Ollama](https://ollama.com) model such as `qwen3:8b`, or `claude-*` with an Anthropic key.

**Benchmark and tests:**

```bash
uv run python benchmark/score.py --model none --split dev                     # rules only, free
uv run python benchmark/score.py --split dev --repeat 3 \
  --model "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b"      # about $1.60
uv run pytest                                                                  # engine tests
uv run --with pytest --with pyyaml --with flask==3.1.2 python -m pytest ci/tests demo/tests
```

## 2. In a client's own pipeline (recommended)

change-intel runs as **three small jobs from one signed image** inside the workflow the client already has. The client's
own scanners, licences and runners stay as they are.

```
pull request
  -> decide        (our image)   risk, evidence, which of the client's jobs run, whether a person must review
  -> client's jobs (their tools) + optional change-intel merge check and dependency check (our image)
  -> human-review  (GitHub)      only when required; approved by someone other than the PR's author
  -> gate          (our image)   the one required check: every chosen job ran, its result is trusted, no new findings
```

**Job selection is on** (accuracy-plan step 14.4, team decision 13 Dec 2026, from v0.3.1): `decide` puts the baseline and
the jobs its rule chooses for the change in `run`; the others are skipped by their condition, and the gate checks every
chosen job. Any problem runs every job; a job with no categories, triggers or profile always runs. For a trust period,
`selection = "advisory"` in the catalogue keeps every job running. On GitLab the
chosen jobs run as a child pipeline (`ci/gitlab/client-pipeline-example.yml`, needs v0.3.5 or later).

### 2.1 Steps

1. **Pick and check the image.** Pin a release digest from [engine-image.md, "Releases"](engine-image.md#releases), never
   `main`. Current: **v1.0.0**,
   `ghcr.io/ahmedtamermahmoud/change-intel@sha256:b47ba6e5cebd535ee22bd21ffa65785eefecaeeb246ba0c93bcb44c132823d5a`.
   Check its signature first:

   ```bash
   cosign verify ghcr.io/ahmedtamermahmoud/change-intel@sha256:<digest> \
     --certificate-identity-regexp '^https://github.com/AhmedTamerMahmoud/change-intel/.github/workflows/engine-image.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

2. **Run `change-intel init`** on a local checkout of the client repository, from this repository's `main` (a release's
   own `ci/` folder pins the release before it):

   ```bash
   cd change-intel/change-intel
   uv run python ci/client_init.py --repo ../../client-repo                 # dry run: prints the plan
   uv run python ci/client_init.py --repo ../../client-repo --write --report init-report.md
   ```

   It finds the jobs that run a known security tool (27 tools in `policy/tool_profiles.toml`), drafts
   `.change-intel/catalogue.toml`, and wires one workflow: `needs: decide` and the run condition on each tool job, the
   hand-over steps for SARIF jobs, and the `decide` / `human-review` / `gate` jobs with the pinned image. It never
   changes a scan step. **Read its report:** matrix jobs, reusable-workflow jobs, a job's own `if:` and jobs in other
   workflows are listed for you to finish by hand. It writes files only; open the pull request with your own `git` /
   `gh`. Without `init`, copy the jobs from
   [`ci/github/client-pipeline-example.yml`](../change-intel/ci/github/client-pipeline-example.yml) (its header lists
   every line a job needs).

3. **Check the catalogue** (`.change-intel/catalogue.toml`, read from the base branch, never from the PR):

   ```toml
   schema = 1

   [settings]
   baseline = ["tests", "gitleaks"]   # the client's minimum: always runs, the AI can never remove it
   fail_on_findings = true
   findings = "new"                   # only findings the PR introduced fail the gate (SARIF jobs)
   review_risk = "high"               # at or above: a person must approve

   [jobs.tests]                       # the app's own tests: only the job result counts
   format = "exit"

   [jobs.gitleaks]
   results = "gitleaks.sarif"
   format = "sarif"

   [jobs.osv]
   profile = "osv-scanner"            # defaults from the tool knowledge base
   results = "osv.sarif"
   triggers = ["deps.changed"]        # always when a manifest changes
   ```

   Job fields: `job` (workflow job id, default the catalogue id), `results`, `format` (`sarif`, `junit`, `exit`),
   `categories`, `min_risk`, `triggers`, `profile`, `findings`, `description`. Validate it:
   `uv run python ci/client_catalogue.py --catalogue ../../client-repo/.change-intel/catalogue.toml`.

4. **Model key (optional):** secret `CHANGE_INTEL_MODEL_KEY` (an OpenRouter key). Default models Gemma-4-31B +
   Qwen3.8-27B. Without it the engine runs rules only. Only the diff goes to the model; the merge and dependency jobs
   never get the key. Fork PRs get no secrets and run rules only.

5. **Reviewers:** Settings → Environments → `security-review` → required reviewers. GitHub offers this on public
   repositories, and on private ones only with Enterprise. The `human-review` job also refuses an approval by the PR's
   own author, so **at least two people** need review rights.

6. **Branch protection on `main`:** require only the `change-intel gate` check, **and tick "Do not allow bypassing the
   above settings"** (in a ruleset: an empty bypass list). Without it an administrator can merge past the gate; it
   happened twice in our own client demo. Add CODEOWNERS on `.github/workflows/` and `.change-intel/`.

7. **change-intel's merge and dependency checks** (on by default in the example; delete a job, its `needs` entries and
   its `--check` to leave it out): `change-intel merge-check` finds logic bugs that appear only when this PR meets the
   base branch or another open PR (needs `pull-requests: read` and full git history); `change-intel dependencies` finds
   vulnerable dependencies the code really reaches. Either can make a review required; neither can clear one.

### 2.2 Clients without internet (air-gapped)

The dependency check reads mirrors and an offline advisory pack from repository variables (or secrets, for an address
that carries a token):

| Variable | What |
|---|---|
| `CHANGE_INTEL_OSV_URL`, `CHANGE_INTEL_PYPI_URL`, `CHANGE_INTEL_NPM_REGISTRY`, `CHANGE_INTEL_GITHUB_URL` | the client's mirrors (Artifactory, Nexus, a GitHub Enterprise host) |
| `CHANGE_INTEL_ADVISORY_PACK` | an absolute folder on a self-hosted runner holding the offline pack (mounted read-only); set but missing fails the job |

We publish a signed pack every week: `ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack:<YYYYMMDD>` and `:latest`
(PyPI + npm). On a machine that can reach the registry, `ci/pull_advisory_pack.py` checks the signature, checks every file
and swaps the runner's folder in one step:

```bash
python3 ci/pull_advisory_pack.py --dest /srv/change-intel/advisory-pack \
  --engine-image ghcr.io/ahmedtamermahmoud/change-intel@sha256:<digest>
```

No data at all means `unknown` and a required review, never "safe". The pack's age is shown, not enforced. Details:
[m3-merge-check-and-depfix.md](m3-merge-check-and-depfix.md) section 3.

### 2.3 What every pull request gets

The decision and the reasons (risk, areas with file:line evidence, the jobs chosen, merge clashes, reachable
dependencies) in the run's job summaries, the client's own scans, a reviewer's approval when the risk is high, and one
pass / fail gate. Unlike our full pipeline, the client pipeline does not post a PR comment yet. The gate trusts a result only
when it matches the SHA-256 its own job output, so a job that runs the PR's code cannot swap another job's report.

A ready example repository: [`abdelrahman-eladwy/change-intel-client-demo`](https://github.com/abdelrahman-eladwy/change-intel-client-demo),
built by `demo/setup_demo_repo.py --client --engine-image <digest>` (`change-intel/demo/client/`).

## 3. Our full pipeline

For a repository with no security jobs of its own. This is the pipeline of the hackathon's first milestones: our
catalogue's scans, the assessment, the checks, the PR comment and the gate, from one reusable workflow.

1. **Copy two files** from `change-intel/ci/github/`:
   - `change-intel.yml` → `.github/workflows/change-intel.yml`
   - `example-caller.yml` → `.github/workflows/security.yml`

   In `security.yml` set `engine-repository: AhmedTamerMahmoud/change-intel` and `engine-ref` (better a commit SHA), or
   `engine-image` (a release digest; then no engine checkout is needed). If ZAP and the two-user access test should
   run, set `app-start` (the command that starts your app) and `app-url`; otherwise leave them empty and set
   `allow-skipped: true`.
2. **Add the model key:** secret `OPENROUTER_API_KEY`. Without it the engine runs rules only.
3. **Add the reviewers:** environment `security-review` with required reviewers, as in 2.1 step 5.
4. **Require the gate:** required status check `change-intel / change-intel gate`, for administrators too.
5. **Optional, two-user access test:** add `.change-intel/authz.toml` (users, login, objects, checks); example in
   `change-intel/demo/app/.change-intel/authz.toml`.

**Nightly jobs (optional):**
- Dependency fixes: copy `change-intel-depfix.yml` and `example-depfix-caller.yml` (as `security-depfix.yml`); set
  `install-command` and `test-command`. Opens draft pull requests only; never merges. (Plan step 15, proposed, moves
  the install and tests into the client's own CI.)
- Full scan: copy `change-intel-nightly.yml` and `example-nightly-caller.yml` (as `security-nightly.yml`). Runs every test
  once a night on the whole default branch.

**Security notes (both pipelines):** the engine and the policy always come from the base branch or a pinned image, never
from the pull request, so a PR cannot weaken the checks that judge it. No `pull_request_target`; every action is pinned to
a commit SHA.

Full reference (every input, every script): `change-intel/ci/README.md`. Demo runbooks: `change-intel/demo/REHEARSAL.md`,
[management-demo.md](archive/management-demo.md).

## 4. Changing what runs

- **In a client's pipeline:** the client's `.change-intel/catalogue.toml` (baseline, `findings`, `review_risk`, each job's
  areas, risk and triggers). Tool defaults: `change-intel/policy/tool_profiles.toml`.
- **In our full pipeline:** `change-intel/policy/tests.toml` (the catalogue). The baseline list there always runs.
- **Rules:** `change-intel/rules/paths.toml`, `content.toml`, `semgrep/`. Rerun
  `uv run python benchmark/score.py --model none --split dev` after a rule change (and name the accuracy-plan step).
- **Settings** (timeouts, model options): `change-intel/config.toml`, see `src/change_intel/config.py`.
